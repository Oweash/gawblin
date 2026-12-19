"""Read AWS IAM access-key metadata with an independent AWS profile."""

from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from gawblin.provider_status import KeyReference, ProviderConnection, ProviderStatus


class AwsIamAdapter:
    def __init__(self, transport: Callable[..., Mapping[str, Any]] | None = None):
        self.transport = transport

    def _transport(self, operation: str, parameters: dict[str, str], connection: ProviderConnection):
        if self.transport is not None:
            return self.transport(operation, parameters, connection)
        import boto3
        from botocore.config import Config

        profile = connection.identity.removeprefix("profile:")
        session = boto3.Session(profile_name=profile)
        options = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 1})
        account = session.client("sts", config=options).get_caller_identity().get("Account")
        if account != connection.scope:
            raise PermissionError("provider identity scope mismatch")
        return session.client("iam", config=options).list_access_keys(**parameters)

    def lookup(self, candidate: KeyReference, connection: ProviderConnection) -> ProviderStatus:
        if (
            candidate.provider != "aws" or connection.provider != "aws"
            or candidate.credential_type != "aws-iam-access-key" or candidate.scope != connection.scope
        ):
            return ProviderStatus(reason="scope-not-configured")
        user = connection.options.get("user")
        if not user:
            return ProviderStatus(reason="missing-user-scope")
        parameters = {"UserName": user}
        records = []
        seen = set()
        for _ in range(100):
            page = self._transport("ListAccessKeys", parameters, connection)
            entries = page.get("AccessKeyMetadata")
            if not isinstance(entries, list):
                return ProviderStatus(reason="invalid-provider-response")
            records.extend(entry for entry in entries if isinstance(entry, dict) and entry.get("AccessKeyId") == candidate.identifier)
            if page.get("IsTruncated") is False:
                break
            marker = page.get("Marker")
            if page.get("IsTruncated") is not True or not isinstance(marker, str) or not marker or marker in seen:
                return ProviderStatus(reason="incomplete-inventory")
            seen.add(marker)
            parameters = {"UserName": user, "Marker": marker}
        else:
            return ProviderStatus(reason="incomplete-inventory")
        if len(records) != 1:
            return ProviderStatus(reason="no-exact-match" if not records else "ambiguous-match")
        state = {"Active": "active", "Inactive": "inactive", "Expired": "inactive"}.get(records[0].get("Status"))
        if state is None:
            return ProviderStatus(reason="unsupported-provider-state")
        return ProviderStatus(
            state, "provider-record-" + state, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "aws-iam", candidate.match_quality,
        )
