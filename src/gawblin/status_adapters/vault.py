"""Vault accessor lookup using a separately authorized operator identity.

https://developer.hashicorp.com/vault/api-docs/auth/token#lookup-a-token-accessor
"""

from ._metadata import InventoryAdapter, expired


class VaultAdapter(InventoryAdapter):
    provider = "vault"
    operation = "vault.accessor"

    def normalize(self, payload, candidate):
        record = payload.get("data")
        if not isinstance(record, dict) or record.get("accessor") != candidate.identifier:
            return "unknown", "no-exact-record"
        if expired(record.get("expire_time")):
            return "inactive", "provider-record-expired"
        return "unknown", "expiry-metadata-only"
