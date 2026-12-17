"""Read-only collectors for supported local security log sources."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from sentinelai.ingestion.models import RawLogEntry


@dataclass(frozen=True)
class CollectionResult:
    """Collected records and non-fatal source errors."""

    entries: tuple[RawLogEntry, ...] = ()
    errors: tuple[str, ...] = ()


class WindowsEventLogCollector:
    """Collect Security-channel records through the optional pywin32 API."""

    def __init__(self, log_name: str = "Security", max_events: int = 100,
                 event_reader: Callable[[], Iterable[Any]] | None = None) -> None:
        if max_events < 1:
            raise ValueError("max_events must be greater than zero")
        self.log_name = log_name
        self.max_events = max_events
        self._event_reader = event_reader

    def collect(self) -> CollectionResult:
        """Return recent records without changing the Windows event log."""
        if self._event_reader is not None:
            try:
                records = list(self._event_reader())[: self.max_events]
                return CollectionResult(tuple(self._convert(record) for record in records))
            except (OSError, PermissionError, RuntimeError) as exc:
                return CollectionResult(errors=(f"Windows event reader unavailable: {exc}",))

        try:
            import win32evtlog  # type: ignore[import-not-found]
        except ImportError:
            return CollectionResult(errors=("Windows Event Log support requires pywin32.",))

        handle = None
        entries: list[RawLogEntry] = []
        try:
            handle = win32evtlog.OpenEventLog(None, self.log_name)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            while len(entries) < self.max_events:
                records = win32evtlog.ReadEventLog(handle, flags, 0)
                if not records:
                    break
                for record in records:
                    entries.append(self._convert(record))
                    if len(entries) >= self.max_events:
                        break
        except (OSError, PermissionError, RuntimeError) as exc:
            return CollectionResult(tuple(entries), (f"Windows event log access failed: {exc}",))
        finally:
            if handle is not None:
                try:
                    win32evtlog.CloseEventLog(handle)
                except OSError:
                    pass
        return CollectionResult(tuple(entries))

    @staticmethod
    def _convert(record: Any) -> RawLogEntry:
        event_id = getattr(record, "EventID", None)
        if event_id is not None:
            event_id = int(event_id) & 0xFFFF
        inserts = getattr(record, "StringInserts", None) or ()
        message = " ".join(str(value) for value in inserts)
        return RawLogEntry(
            raw=message,
            source=str(getattr(record, "SourceName", "Windows Event Log")),
            event_id=event_id,
            timestamp=getattr(record, "TimeGenerated", None),
            metadata={"computer": getattr(record, "ComputerName", None)},
        )


class LinuxLogFileCollector:
    """Read common Linux authentication logs, or explicitly supplied paths."""

    DEFAULT_PATHS = (Path("/var/log/auth.log"), Path("/var/log/secure"))

    def __init__(self, paths: Iterable[str | Path] | None = None, max_lines: int = 1000) -> None:
        if max_lines < 1:
            raise ValueError("max_lines must be greater than zero")
        self.paths = tuple(Path(path) for path in (paths or self.DEFAULT_PATHS))
        self.max_lines = max_lines

    def collect(self) -> CollectionResult:
        entries: list[RawLogEntry] = []
        errors: list[str] = []
        for path in self.paths:
            if len(entries) >= self.max_lines:
                break
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        if line.strip():
                            entries.append(RawLogEntry(raw=line.rstrip("\r\n"), source="linux_auth"))
                        if len(entries) >= self.max_lines:
                            break
            except FileNotFoundError:
                errors.append(f"Log file not found: {path.name}")
            except PermissionError:
                errors.append(f"Permission denied for log file: {path.name}")
            except OSError as exc:
                errors.append(f"Could not read log file {path.name}: {exc}")
        return CollectionResult(tuple(entries), tuple(errors))


class SampleLogCollector(LinuxLogFileCollector):
    """Collect only the repository's clearly labelled simulated sample log."""

    def __init__(self, sample_path: str | Path, max_lines: int = 1000) -> None:
        super().__init__((sample_path,), max_lines=max_lines)

    def collect(self) -> CollectionResult:
        result = super().collect()
        return CollectionResult(
            tuple(
                RawLogEntry(entry.raw, "simulated_sample", entry.event_id, entry.timestamp, entry.metadata)
                for entry in result.entries
                if not entry.raw.lstrip().startswith("#")
            ),
            result.errors,
        )
