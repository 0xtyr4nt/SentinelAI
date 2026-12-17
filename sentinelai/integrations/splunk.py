"""Standard-library Splunk HTTP Event Collector adapter."""

from __future__ import annotations

import json
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from sentinelai.integrations.models import ExportSummary, IntegrationError
from sentinelai.integrations.http import read_bounded_response


class SplunkHECAdapter:
    """Export already-sanitized records to a configured Splunk HEC endpoint."""

    provider_name = "splunk"

    def __init__(
        self,
        hec_url: str,
        token: str,
        index: str | None = None,
        source: str | None = None,
        sourcetype: str | None = None,
        timeout: float = 5.0,
        batch_size: int = 100,
        max_response_bytes: int = 1024 * 1024,
        request_opener: Callable[..., object] = urlopen,
    ) -> None:
        self.hec_url = self._validate_url(hec_url)
        if not isinstance(token, str) or not token.strip():
            raise ValueError("Splunk HEC token is required")
        if timeout <= 0:
            raise ValueError("integration timeout must be greater than zero")
        if batch_size < 1 or batch_size > 1000:
            raise ValueError("integration batch size must be between 1 and 1000")
        if max_response_bytes < 1:
            raise ValueError("provider response limit must be greater than zero")
        self.token = token
        self.index = index
        self.source = source
        self.sourcetype = sourcetype
        self.timeout = timeout
        self.batch_size = batch_size
        self.max_response_bytes = max_response_bytes
        self.request_opener = request_opener

    @staticmethod
    def _validate_url(value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Splunk HEC URL must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Splunk HEC URL cannot contain credentials or query parameters")
        return value.rstrip("/")

    def status(self) -> dict[str, object]:
        """Return safe configuration state without exposing URL or token."""
        return {
            "provider": self.provider_name,
            "configured": True,
            "index": self.index,
            "source": self.source,
            "sourcetype": self.sourcetype,
        }

    def _send_batch(self, records: list[dict[str, object]]) -> ExportSummary:
        events = []
        for record in records:
            event: dict[str, object] = {"event": record}
            if self.index:
                event["index"] = self.index
            if self.source:
                event["source"] = self.source
            if self.sourcetype:
                event["sourcetype"] = self.sourcetype
            events.append(json.dumps(event, separators=(",", ":"), default=str))
        payload = ("\n".join(events) + "\n").encode("utf-8")
        request = Request(
            self.hec_url,
            data=payload,
            headers={
                "Authorization": f"Splunk {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with self.request_opener(request, timeout=self.timeout) as response:
                body = read_bounded_response(response, self.max_response_bytes)
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            raise IntegrationError("Splunk export request failed") from exc
        try:
            result = json.loads(body)
        except (TypeError, ValueError) as exc:
            raise IntegrationError("Splunk returned invalid JSON") from exc
        if not isinstance(result, dict) or ("code" in result and result.get("code") not in {0, "0"}):
            raise IntegrationError("Splunk rejected one or more exported records")
        return ExportSummary(provider=self.provider_name, attempted=len(records), exported=len(records))

    def export(self, records: list[dict[str, object]]) -> ExportSummary:
        """Export records in bounded newline-delimited HEC requests."""
        if not records:
            return ExportSummary(provider=self.provider_name, attempted=0, exported=0)
        totals = ExportSummary(provider=self.provider_name, attempted=0, exported=0)
        for start in range(0, len(records), self.batch_size):
            result = self._send_batch(records[start : start + self.batch_size])
            totals = ExportSummary(
                provider=self.provider_name,
                attempted=totals.attempted + result.attempted,
                exported=totals.exported + result.exported,
                failed=totals.failed + result.failed,
                errors=totals.errors + result.errors,
            )
        return totals
