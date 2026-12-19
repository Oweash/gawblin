"""Cloudflare account-owned token metadata.

https://developers.cloudflare.com/api/accounts/tokens/methods/get/
"""

from datetime import datetime, timezone

from ._metadata import InventoryAdapter, expired, parse_time


class CloudflareAdapter(InventoryAdapter):
    provider = "cloudflare"
    operation = "cloudflare.token"

    def normalize(self, payload, candidate):
        record = payload.get("result") if payload.get("success") is True else None
        if not isinstance(record, dict) or record.get("id") != candidate.identifier:
            return "unknown", "no-exact-record"
        status = record.get("status")
        if status in ("disabled", "expired") or expired(record.get("expires_on")):
            return "inactive", "provider-record-inactive"
        start = parse_time(record.get("not_before"))
        if start and start > datetime.now(timezone.utc):
            return "unknown", "not-yet-valid"
        if record.get("expires_on") and parse_time(record["expires_on"]) is None:
            return "unknown", "invalid-provider-time"
        if record.get("not_before") and start is None:
            return "unknown", "invalid-provider-time"
        if status == "active":
            return "active", "provider-record-active"
        return "unknown", "unsupported-provider-state"
