"""OCI public signing-key metadata for an explicitly configured user.

https://docs.oracle.com/en-us/iaas/tools/python/latest/api/identity/client/oci.identity.IdentityClient.html
"""

from ._metadata import InventoryAdapter, exact


def oci_metadata(operation, parameters, connection):
    import oci

    if not connection.identity.startswith("profile:"):
        raise ValueError("OCI management identity must be a configured profile")
    config = oci.config.from_file(profile_name=connection.identity[8:])
    client = oci.identity.IdentityClient(config, timeout=(5, 10), retry_strategy=oci.retry.NoneRetryStrategy())
    response = client.list_api_keys(connection.options["user_id"])
    if response.headers.get("opc-next-page"):
        raise ValueError("incomplete metadata inventory")
    return {"keys": [oci.util.to_dict(key) for key in response.data]}


class OciIamAdapter(InventoryAdapter):
    provider = "oci"
    operation = "oci.api-keys"

    def __init__(self, transport=None):
        super().__init__(transport or oci_metadata)

    def normalize(self, payload, candidate):
        record = exact(payload.get("keys"), "fingerprint", candidate.identifier)
        if record is None:
            return "unknown", "no-exact-record"
        state = record.get("lifecycle_state")
        if state == "ACTIVE":
            return "active", "provider-record-active"
        if state in ("INACTIVE", "DELETED"):
            return "inactive", "provider-record-inactive"
        return "unknown", "unsupported-provider-state"
