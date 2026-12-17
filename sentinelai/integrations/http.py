"""Bounded response handling for external integration adapters."""

from __future__ import annotations

from typing import Any

from sentinelai.integrations.models import IntegrationError


def read_bounded_response(response: Any, maximum_bytes: int) -> str:
    """Read a provider response without allowing unbounded memory growth."""
    if maximum_bytes < 1:
        raise IntegrationError("provider response limit is invalid")
    headers = getattr(response, "headers", None)
    content_length = headers.get("Content-Length") if headers is not None else None
    try:
        if content_length is not None and int(content_length) > maximum_bytes:
            raise IntegrationError("provider response exceeded the configured size limit")
    except (TypeError, ValueError) as exc:
        raise IntegrationError("provider response length is invalid") from exc
    try:
        body = response.read(maximum_bytes + 1)
    except TypeError:
        body = response.read()
    if not isinstance(body, bytes) or len(body) > maximum_bytes:
        raise IntegrationError("provider response exceeded the configured size limit")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrationError("provider response encoding is invalid") from exc
