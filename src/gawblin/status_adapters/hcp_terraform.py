"""HCP Terraform user token metadata.

https://developer.hashicorp.com/terraform/cloud-docs/api-docs/user-tokens
"""

from ._metadata import InventoryAdapter, expired


class HcpTerraformAdapter(InventoryAdapter):
    provider = "hcp-terraform"
    operation = "terraform.token"

    def normalize(self, payload, candidate):
        record = payload.get("data")
        if not isinstance(record, dict) or record.get("id") != candidate.identifier:
            return "unknown", "no-exact-record"
        attributes = record.get("attributes")
        if isinstance(attributes, dict) and expired(attributes.get("expired-at")):
            return "inactive", "provider-record-expired"
        return "unknown", "expiry-metadata-only"
