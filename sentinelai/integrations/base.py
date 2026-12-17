"""Provider-neutral external export interface."""

from typing import Protocol

from sentinelai.integrations.models import ExportSummary


class IntegrationAdapter(Protocol):
    """Contract implemented by optional external event providers."""

    provider_name: str

    def status(self) -> dict[str, object]:
        """Return non-sensitive configuration status without network access."""

    def export(self, records: list[dict[str, object]]) -> ExportSummary:
        """Export sanitized records without changing local persistence."""
