"""Optional external security-platform adapters."""

from sentinelai.integrations.elasticsearch import ElasticsearchAdapter
from sentinelai.integrations.models import ExportSummary, IntegrationError
from sentinelai.integrations.splunk import SplunkHECAdapter

__all__ = ["ElasticsearchAdapter", "ExportSummary", "IntegrationError", "SplunkHECAdapter"]
