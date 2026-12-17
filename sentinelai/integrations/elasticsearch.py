"""Small standard-library Elasticsearch Bulk API adapter."""

from __future__ import annotations

import json
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from sentinelai.integrations.models import ExportSummary, IntegrationError
from sentinelai.integrations.http import read_bounded_response


class ElasticsearchAdapter:
    """Export sanitized records to a configured Elasticsearch index."""

    provider_name = "elasticsearch"

    def __init__(
        self,
        base_url: str,
        index: str,
        api_key: str | None = None,
        timeout: float = 5.0,
        batch_size: int = 100,
        max_response_bytes: int = 1024 * 1024,
        request_opener: Callable[..., object] = urlopen,
    ) -> None:
        self.base_url = self._validate_url(base_url)
        self.index = self._validate_index(index)
        if timeout <= 0:
            raise ValueError("integration timeout must be greater than zero")
        if batch_size < 1 or batch_size > 1000:
            raise ValueError("integration batch size must be between 1 and 1000")
        if max_response_bytes < 1:
            raise ValueError("provider response limit must be greater than zero")
        self.api_key = api_key
        self.timeout = timeout
        self.batch_size = batch_size
        self.max_response_bytes = max_response_bytes
        self.request_opener = request_opener

    @staticmethod
    def _validate_url(value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Elasticsearch URL must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Elasticsearch URL cannot contain credentials or query parameters")
        return value.rstrip("/")

    @staticmethod
    def _validate_index(value: str) -> str:
        if not value or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for character in value):
            raise ValueError("Elasticsearch index contains unsupported characters")
        return value

    def status(self) -> dict[str, object]:
        return {"provider": self.provider_name, "configured": True, "index": self.index}

    def _bulk(self, records: list[dict[str, object]]) -> ExportSummary:
        lines: list[str] = []
        for record in records:
            lines.append(json.dumps({"index": {"_index": self.index}}, separators=(",", ":")))
            lines.append(json.dumps(record, separators=(",", ":"), default=str))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        headers = {"Content-Type": "application/x-ndjson", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        request = Request(f"{self.base_url}/_bulk", data=payload, headers=headers, method="POST")
        try:
            with self.request_opener(request, timeout=self.timeout) as response:
                body = read_bounded_response(response, self.max_response_bytes)
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            raise IntegrationError("Elasticsearch export request failed") from exc
        try:
            result = json.loads(body)
        except (TypeError, ValueError) as exc:
            raise IntegrationError("Elasticsearch returned invalid JSON") from exc
        if not isinstance(result, dict) or result.get("errors") is True:
            raise IntegrationError("Elasticsearch rejected one or more exported records")
        return ExportSummary(provider=self.provider_name, attempted=len(records), exported=len(records))

    def export(self, records: list[dict[str, object]]) -> ExportSummary:
        """Export records in bounded Bulk API requests."""
        if not records:
            return ExportSummary(provider=self.provider_name, attempted=0, exported=0)
        totals = ExportSummary(provider=self.provider_name, attempted=0, exported=0)
        for start in range(0, len(records), self.batch_size):
            result = self._bulk(records[start : start + self.batch_size])
            totals = ExportSummary(
                provider=self.provider_name,
                attempted=totals.attempted + result.attempted,
                exported=totals.exported + result.exported,
                failed=totals.failed + result.failed,
                errors=totals.errors + result.errors,
            )
        return totals
