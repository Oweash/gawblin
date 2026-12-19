"""Read Google IAM key metadata with an independent Google identity."""

import json
import os
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from gawblin.provider_status import KeyReference, ProviderConnection, ProviderStatus


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GoogleIamAdapter:
    def __init__(self, transport: Callable[..., Mapping[str, Any]] | None = None):
        self.transport = transport

    def _transport(self, resource: str, connection: ProviderConnection):
        if self.transport is not None:
            return self.transport("GetServiceAccountKey", {"name": resource}, connection)
        if not connection.identity.startswith("env:"):
            raise PermissionError("Google inventory requires a separately provisioned identity reference")
        env_name = connection.identity[4:]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", env_name):
            raise PermissionError("invalid Google inventory identity reference")
        token = os.environ.get(env_name, "")
        if not token or not token.isascii() or not token.isprintable() or len(token) > 16384:
            raise PermissionError("Google inventory identity is unavailable")
        url = "https://iam.googleapis.com/v1/" + quote(resource, safe="/@")
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        opener = build_opener(_NoRedirect())
        with opener.open(Request(url, headers=headers), timeout=10) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("provider response is too large")
        return json.loads(raw)

    def lookup(self, candidate: KeyReference, connection: ProviderConnection) -> ProviderStatus:
        if (
            candidate.provider != "gcp" or connection.provider != "gcp"
            or candidate.credential_type != "gcp-service-account-key" or candidate.scope != connection.scope
        ):
            return ProviderStatus(reason="scope-not-configured")
        account = connection.options.get("service_account")
        if (
            not account or not re.fullmatch(r"[A-Za-z0-9.-]+", connection.scope)
            or not re.fullmatch(r"[A-Za-z0-9_@.+-]+", account)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", candidate.identifier)
        ):
            return ProviderStatus(reason="missing-key-scope")
        resource = f"projects/{connection.scope}/serviceAccounts/{account}/keys/{candidate.identifier}"
        record = self._transport(resource, connection)
        if not isinstance(record, Mapping) or record.get("name") != resource:
            return ProviderStatus(reason="no-exact-match")
        now = datetime.now(timezone.utc)
        disabled = record.get("disabled")
        if type(disabled) is not bool:
            return ProviderStatus(reason="unsupported-provider-state")
        try:
            after = datetime.fromisoformat(record["validAfterTime"].replace("Z", "+00:00"))
            before = datetime.fromisoformat(record["validBeforeTime"].replace("Z", "+00:00"))
            if after.tzinfo is None or before.tzinfo is None or after >= before:
                return ProviderStatus(reason="invalid-validity-window")
        except (KeyError, ValueError, TypeError, AttributeError):
            return ProviderStatus(reason="invalid-validity-window")
        state = "inactive" if disabled or now < after or now >= before else "active"
        reason = "not-yet-valid" if not disabled and now < after else "provider-record-" + state
        return ProviderStatus(state, reason, now.strftime("%Y-%m-%dT%H:%M:%SZ"), "google-iam", candidate.match_quality)
