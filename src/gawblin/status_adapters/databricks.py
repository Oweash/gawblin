"""Databricks workspace token-management metadata.

https://docs.databricks.com/api/token-management/v1/get-token
"""

from datetime import datetime, timezone

from ._metadata import InventoryAdapter


class DatabricksAdapter(InventoryAdapter):
    provider = "databricks"
    operation = "databricks.token"

    def normalize(self, payload, candidate):
        record = payload.get("token_info")
        if not isinstance(record, dict) or record.get("token_id") != candidate.identifier:
            return "unknown", "no-exact-record"
        expiry = record.get("expiry_time")
        if type(expiry) is int and 0 < expiry <= datetime.now(timezone.utc).timestamp() * 1000:
            return "inactive", "provider-record-expired"
        return "unknown", "expiry-metadata-only"
