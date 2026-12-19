"""Entra application credential metadata through Microsoft Graph.

https://learn.microsoft.com/en-us/graph/api/application-get
"""

from ._metadata import InventoryAdapter, exact, expired


class EntraAdapter(InventoryAdapter):
    provider = "entra"
    operation = "entra.application"

    def normalize(self, payload, candidate):
        records = payload.get("passwordCredentials", []) + payload.get("keyCredentials", [])
        record = exact(records, "keyId", candidate.identifier)
        if record is None:
            return "unknown", "no-exact-record"
        if expired(record.get("endDateTime")):
            return "inactive", "provider-record-expired"
        return "unknown", "validity-window-only"
