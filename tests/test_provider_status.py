import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from gawblin.provider_config import ProviderConfigError, load_provider_config
from gawblin.provider_status import (
    Binding,
    KeyReference,
    ProviderConfig,
    ProviderConnection,
    ProviderStatus,
    binding_fingerprint,
    lookup_status,
    resolve_key_reference,
)


def test_scoped_lookup_and_offline_default(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    config_file = tmp_path / "provider.json"
    config_file.write_text(json.dumps({
        "version": 1,
        "connections": [{
            "provider": "aws", "scope": "111111111111", "identity": "read-only",
            "options": {"user": "demo"},
        }],
    }), encoding="utf-8")
    config = load_provider_config(config_file, repo)
    calls = []
    class Adapter:
        def lookup(self, candidate, connection):
            calls.append(candidate)
            return ProviderStatus("active", "provider-record-active", "2026-12-13T00:00:00Z", "aws", candidate.match_quality)
    candidate = KeyReference("aws", "aws-access-key", "111111111111", "AKIA_FAKE", "identifier-only")
    assert lookup_status(candidate, None, {"aws": Adapter()}).state == "unknown"
    assert lookup_status(replace(candidate, scope="222222222222"), config, {"aws": Adapter()}).state == "unknown"
    assert calls == []
    assert lookup_status(candidate, config, {"aws": Adapter()}).state == "active"
    assert len(calls) == 1
    inside = repo / "provider.json"
    inside.write_bytes(config_file.read_bytes())
    with pytest.raises(ProviderConfigError):
        load_provider_config(inside, repo)


@pytest.mark.parametrize("error", [PermissionError(), TimeoutError(), ValueError(), ImportError()])
def test_status_survives_permission_error_and_partial_inventory(error):
    class Adapter:
        def lookup(self, candidate, connection):
            raise error
    config = ProviderConfig((ProviderConnection("aws", "111111111111", "readonly"),))
    candidate = KeyReference("aws", "aws-access-key", "111111111111", "AKIA_FAKE")
    result = lookup_status(candidate, config, {"aws": Adapter()})
    assert result.state == "unknown"
    assert result.reason in {"permission-denied", "timeout", "lookup-failed", "missing-provider-sdk"}


def test_resolver_does_not_link_an_id_to_adjacent_secret():
    detection = SimpleNamespace(provider="aws", credential_type="aws-access-key", identifier="AKIA_FAKE")
    finding = SimpleNamespace(secret="fake_placeholder_secret")
    config = ProviderConfig((ProviderConnection("aws", "111111111111", "readonly"),))
    result = resolve_key_reference(finding, detection, config)
    assert result.match_quality == "identifier-only"
    duplicate = ProviderConfig((*config.connections, replace(config.connections[0], scope="222222222222")))
    assert resolve_key_reference(finding, detection, duplicate) is None


def test_config_rejects_raw_credentials_and_duplicate_members(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    config = tmp_path / "config.json"
    config.write_text('{"version":1,"version":1,"connections":[]}', encoding="utf-8")
    with pytest.raises(ProviderConfigError):
        load_provider_config(config, repo)
    config.write_text(json.dumps({"version": 1, "connections": [{
        "provider": "aws", "scope": "111111111111", "identity": "readonly",
        "options": {"secret_key": "do-not-store"},
    }]}), encoding="utf-8")
    with pytest.raises(ProviderConfigError):
        load_provider_config(config, repo)


def test_provisioning_binding_matches_full_value_and_exact_scope(monkeypatch):
    binding = Binding("aws", "aws-iam-access-key", "111111111111", "AKIA_FAKE", "")
    key = bytes(range(32))
    secret = "fake_only_never_used_as_credential"
    binding = replace(binding, fingerprint=binding_fingerprint(secret, binding, key))
    monkeypatch.setenv("GAWBLIN_TEST_BINDING_KEY", key.hex())
    config = ProviderConfig(
        (ProviderConnection("aws", "111111111111", "readonly"),),
        (binding,), "GAWBLIN_TEST_BINDING_KEY",
    )
    detection = SimpleNamespace(provider="aws", credential_type="aws-iam-access-key", identifier=None)
    result = resolve_key_reference(SimpleNamespace(secret=secret), detection, config)
    assert result.match_quality == "credential-linked"
    assert resolve_key_reference(SimpleNamespace(secret=secret + "different"), detection, config) is None
    mismatched = replace(config, connections=(replace(config.connections[0], scope="222222222222"),))
    assert resolve_key_reference(SimpleNamespace(secret=secret), detection, mismatched) is None
