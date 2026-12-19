"""GitLab scoped token metadata from the documented token inventory APIs.

https://docs.gitlab.com/api/personal_access_tokens/
https://docs.gitlab.com/api/project_access_tokens/
https://docs.gitlab.com/api/group_access_tokens/
https://docs.gitlab.com/api/deploy_tokens/
"""

from ._metadata import InventoryAdapter, expired, parse_time


class GitlabAdapter(InventoryAdapter):
    provider = "gitlab"
    operation = "gitlab.token"

    def normalize(self, payload, candidate):
        if str(payload.get("id")) != candidate.identifier:
            return "unknown", "no-exact-record"
        expiry = payload.get("expires_at")
        if isinstance(expiry, str) and len(expiry) == 10:
            expiry += "T00:00:00+00:00"
        if payload.get("revoked") is True or expired(expiry):
            return "inactive", "provider-record-inactive"
        if expiry is not None and parse_time(expiry) is None:
            return "unknown", "invalid-provider-time"
        if payload.get("active") is True and payload.get("revoked") is False:
            return "active", "provider-record-active"
        return "unknown", "insufficient-metadata"
