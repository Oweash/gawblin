import pytest

from gawblin.provider_status import KeyReference, ProviderConnection
from gawblin.status_adapters.aws_iam import AwsIamAdapter
from gawblin.status_adapters.google_iam import GoogleIamAdapter


def test_aws_exact_key_and_google_validity_window():
    candidate = KeyReference("aws", "aws-iam-access-key", "111111111111", "AKIA_FAKE")
    connection = ProviderConnection("aws", "111111111111", "readonly", {"user": "demo"})
    calls = []
    def transport(operation, parameters, connection):
        calls.append((operation, parameters))
        return {"AccessKeyMetadata": [{"AccessKeyId": "AKIA_FAKE", "Status": "Active"}], "IsTruncated": False}
    assert AwsIamAdapter(transport=transport).lookup(candidate, connection).state == "active"
    assert calls[0][1]["UserName"] == "demo"
    missing = AwsIamAdapter(transport=lambda *args: {"AccessKeyMetadata": [], "IsTruncated": False})
    assert missing.lookup(candidate, connection).state == "unknown"
    partial = AwsIamAdapter(transport=lambda *args: {"AccessKeyMetadata": [], "IsTruncated": True})
    assert partial.lookup(candidate, connection).state == "unknown"
    google_candidate = KeyReference("gcp", "gcp-service-account-key", "demo-project", "key-1")
    google_connection = ProviderConnection("gcp", "demo-project", "readonly", {"service_account": "demo@demo-project.iam.gserviceaccount.com"})
    body = {
        "name": "projects/demo-project/serviceAccounts/demo@demo-project.iam.gserviceaccount.com/keys/key-1",
        "disabled": False, "validAfterTime": "2020-01-01T00:00:00Z", "validBeforeTime": "2099-01-01T00:00:00Z",
    }
    adapter = GoogleIamAdapter(transport=lambda *args: body)
    assert adapter.lookup(google_candidate, google_connection).state == "active"
    body["disabled"] = True
    assert adapter.lookup(google_candidate, google_connection).state == "inactive"
    body["name"] += "-other"
    assert adapter.lookup(google_candidate, google_connection).state == "unknown"


@pytest.mark.parametrize(("status", "expected"), [("Inactive", "inactive"), ("Expired", "inactive"), ("Creating", "unknown")])
def test_aws_explicit_states_and_full_inventory(status, expected):
    candidate = KeyReference("aws", "aws-iam-access-key", "111111111111", "AKIA_FAKE")
    connection = ProviderConnection("aws", "111111111111", "readonly", {"user": "demo"})
    def request(operation, parameters, connection):
        if "Marker" not in parameters:
            return {"AccessKeyMetadata": [], "IsTruncated": True, "Marker": "page-2"}
        return {"AccessKeyMetadata": [{"AccessKeyId": "AKIA_FAKE", "Status": status}], "IsTruncated": False}
    assert AwsIamAdapter(transport=request).lookup(candidate, connection).state == expected


def test_adapter_types_cannot_cross_credential_scopes():
    calls = []
    def request(*args):
        calls.append(args)
        return {}
    candidate = KeyReference("aws", "unrelated-type", "111111111111", "AKIA_FAKE")
    connection = ProviderConnection("aws", "111111111111", "readonly", {"user": "demo"})
    assert AwsIamAdapter(transport=request).lookup(candidate, connection).state == "unknown"
    assert calls == []


def test_google_uses_independently_provisioned_identity(monkeypatch):
    import gawblin.status_adapters.google_iam as module
    candidate = KeyReference("gcp", "gcp-service-account-key", "demo-project", "key-1")
    connection = ProviderConnection(
        "gcp", "demo-project", "env:GAWBLIN_GOOGLE_TEST_IDENTITY",
        {"service_account": "demo@demo-project.iam.gserviceaccount.com"},
    )
    calls = []
    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, request.get_header("Authorization"), timeout))
            raise PermissionError("mock only")
    monkeypatch.setattr(module, "build_opener", lambda *args: Opener())
    monkeypatch.setenv("GAWBLIN_GOOGLE_TEST_IDENTITY", "FAKE_INVENTORY_IDENTITY")
    with pytest.raises(PermissionError):
        GoogleIamAdapter().lookup(candidate, connection)
    assert calls == [(
        "https://iam.googleapis.com/v1/projects/demo-project/serviceAccounts/demo@demo-project.iam.gserviceaccount.com/keys/key-1",
        "Bearer FAKE_INVENTORY_IDENTITY", 10,
    )]


def test_google_rejects_path_shaped_scope_before_request():
    calls = []
    connection = ProviderConnection(
        "gcp", "demo-project/other", "env:UNUSED", {"service_account": "demo@demo-project.iam.gserviceaccount.com"},
    )
    candidate = KeyReference("gcp", "gcp-service-account-key", connection.scope, "key-1")
    adapter = GoogleIamAdapter(transport=lambda *args: calls.append(args) or {})
    assert adapter.lookup(candidate, connection).state == "unknown"
    assert calls == []
