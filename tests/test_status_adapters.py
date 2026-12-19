"""Account inventory tests use synthetic metadata and injected transports."""

from datetime import datetime, timedelta, timezone

import pytest

from gawblin.provider_status import KeyReference, ProviderConnection
from gawblin.status_adapters import _metadata, default_adapters


def stamp(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


@pytest.mark.parametrize(("provider", "payload", "state"), [
    ("oci", {"keys": [{"fingerprint": "fake-id", "lifecycle_state": "ACTIVE"}]}, "active"),
    ("oci", {"keys": [{"fingerprint": "fake-id", "lifecycle_state": "CREATING"}]}, "unknown"),
    ("cloudflare", {"success": True, "result": {"id": "fake-id", "status": "active"}}, "active"),
    ("cloudflare", {"success": True, "result": {"id": "fake-id", "status": "disabled"}}, "inactive"),
    ("gitlab", {"id": "fake-id", "active": True, "revoked": False, "expires_at": stamp(1)[:10]}, "active"),
    ("gitlab", {"id": "fake-id", "active": False, "revoked": True}, "inactive"),
    ("entra", {"passwordCredentials": [{"keyId": "fake-id", "startDateTime": stamp(-3), "endDateTime": stamp(3)}]}, "unknown"),
    ("entra", {"passwordCredentials": [{"keyId": "fake-id", "endDateTime": stamp(-1)}]}, "inactive"),
    ("databricks", {"token_info": {"token_id": "fake-id", "expiry_time": 1}}, "inactive"),
    ("databricks", {"token_info": {"token_id": "fake-id", "expiry_time": 9999999999999}}, "unknown"),
    ("snowflake", {"tokens": [{"name": "fake-id", "status": "ACTIVE"}]}, "unknown"),
    ("snowflake", {"tokens": [{"name": "fake-id", "status": "DISABLED"}]}, "unknown"),
    ("vault", {"data": {"accessor": "fake-id", "expire_time": stamp(-1)}}, "inactive"),
    ("vault", {"data": {"accessor": "fake-id", "expire_time": stamp(1), "ttl": 100}}, "unknown"),
    ("hcp-terraform", {"data": {"id": "fake-id", "attributes": {"expired-at": stamp(-1)}}}, "inactive"),
    ("hcp-terraform", {"data": {"id": "fake-id", "attributes": {"expired-at": stamp(1)}}}, "unknown"),
])
def test_adapter_contract(provider, payload, state):
    calls = []

    def metadata(operation, parameters, connection):
        calls.append((operation, parameters, connection))
        return payload

    adapter = type(default_adapters()[provider])(transport=metadata)
    candidate = KeyReference(provider, "test-credential", "approved-account", "fake-id", "credential-linked")
    connection = ProviderConnection(provider, "approved-account", "env:FAKE_MANAGEMENT_IDENTITY", {})
    result = adapter.lookup(candidate, connection)
    assert result.state == state
    assert result.match_quality == "credential-linked"
    assert len(calls) == 1
    assert "Secret" not in repr(calls)


@pytest.mark.parametrize("provider", [
    "oci", "cloudflare", "gitlab", "entra", "databricks", "snowflake", "vault", "hcp-terraform",
])
@pytest.mark.parametrize("case", ["scope", "missing", "denied", "timeout", "malformed"])
def test_adapter_failure_is_unknown(provider, case):
    calls = []

    def metadata(operation, parameters, connection):
        calls.append(operation)
        if case == "denied":
            raise PermissionError("management response includes confidential details")
        if case == "timeout":
            raise TimeoutError("timeout")
        return {} if case == "missing" else {"data": []}

    adapter = type(default_adapters()[provider])(transport=metadata)
    candidate = KeyReference(provider, "test-credential", "other" if case == "scope" else "approved", "fake-id")
    result = adapter.lookup(candidate, ProviderConnection(provider, "approved", "env:FAKE", {}))
    assert result.state == "unknown"
    assert "confidential" not in repr(result)
    assert len(calls) == (0 if case == "scope" else 1)


def test_azure_devops_remains_detection_only_without_metadata_guarantee():
    calls = []
    adapter = type(default_adapters()["azure-devops"])(transport=lambda *args: calls.append(args))
    result = adapter.lookup(
        KeyReference("azure-devops", "pat", "organization", "fake-id"),
        ProviderConnection("azure-devops", "organization", "env:FAKE", {}),
    )
    assert result.state == "unknown"
    assert result.reason == "metadata-only-api-unconfirmed"
    assert calls == []


def test_expansion_does_not_follow_provider_redirects():
    handler = _metadata._NoRedirect()
    assert handler.redirect_request(None, None, 302, "", {}, "https://other.example") is None


def test_metadata_transport_uses_operator_identity_and_bounds_response(monkeypatch):
    captured = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self, limit):
            assert limit == 1024 * 1024 + 1
            return b'{"success":true,"result":{}}'

    class Opener:
        def open(self, request, timeout):
            captured.append(request)
            assert timeout == 10
            return Response()

    monkeypatch.setenv("FAKE_MANAGEMENT_IDENTITY", "synthetic-operator-value")
    monkeypatch.setattr(_metadata, "build_opener", lambda *_: Opener())
    connection = ProviderConnection(
        "cloudflare", "approved-account", "env:FAKE_MANAGEMENT_IDENTITY", {"account_id": "account-1"},
    )
    _metadata.rest_metadata("cloudflare.token", {"identifier": "fake-id"}, connection)
    assert captured[0].full_url == "https://api.cloudflare.com/client/v4/accounts/account-1/tokens/fake-id"
    assert captured[0].get_header("Authorization") == "Bearer synthetic-operator-value"
    assert captured[0].method == "GET" and captured[0].data is None


def test_snowflake_name_without_issuance_binding_stays_unknown():
    adapter = type(default_adapters()["snowflake"])(transport=lambda *_: {
        "tokens": [{"name": "fake-id", "status": "ACTIVE"}],
    })
    result = adapter.lookup(
        KeyReference("snowflake", "pat", "account", "fake-id"),
        ProviderConnection("snowflake", "account", "env:FAKE", {}),
    )
    assert result.state == "unknown"
    assert result.reason == "issuance-binding-required"


def test_missing_optional_sdk_yields_unknown():
    def absent(*_):
        raise ImportError("missing provider SDK")

    adapter = type(default_adapters()["oci"])(transport=absent)
    result = adapter.lookup(
        KeyReference("oci", "signing-key", "account", "fake-id"),
        ProviderConnection("oci", "account", "profile:FAKE", {}),
    )
    assert result.state == "unknown"
    assert result.reason == "missing-sdk"


def test_cloudflare_active_record_with_future_start_stays_unknown():
    adapter = type(default_adapters()["cloudflare"])(transport=lambda *_: {
        "success": True, "result": {"id": "fake-id", "status": "active", "not_before": stamp(1)},
    })
    result = adapter.lookup(
        KeyReference("cloudflare", "token", "account", "fake-id", "credential-linked"),
        ProviderConnection("cloudflare", "account", "env:FAKE", {}),
    )
    assert result.state == "unknown"
    assert result.reason == "not-yet-valid"


@pytest.mark.parametrize(("created_on", "expected"), [
    ("2026-12-01T00:00:00Z", "active"),
    ("2026-12-02T00:00:00Z", "unknown"),
])
def test_snowflake_checks_remote_issuance_time(created_on, expected):
    adapter = type(default_adapters()["snowflake"])(transport=lambda *_: {
        "tokens": [{"name": "fake-id", "status": "ACTIVE", "created_on": created_on}],
    })
    result = adapter.lookup(
        KeyReference("snowflake", "pat", "account", "fake-id@2026-12-01T00:00:00Z", "credential-linked"),
        ProviderConnection("snowflake", "account", "env:FAKE", {}),
    )
    assert result.state == expected
