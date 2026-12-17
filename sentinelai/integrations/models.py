"""Provider-neutral integration result types."""

from dataclasses import dataclass, field


class IntegrationError(Exception):
    """A safe, provider-neutral integration failure."""


@dataclass(frozen=True)
class ExportSummary:
    """Counts returned by an external export operation."""

    provider: str
    attempted: int
    exported: int
    failed: int = 0
    errors: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "attempted": self.attempted,
            "exported": self.exported,
            "failed": self.failed,
            "errors": list(self.errors),
        }
