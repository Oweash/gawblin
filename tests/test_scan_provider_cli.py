import json

import pytest

from gawblin import cli
from gawblin.provider_status import Binding, binding_fingerprint
from gawblin.status_adapters.cloudflare import CloudflareAdapter


@pytest.fixture
def scan(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    fake = "ghp_SYNTHETIC_CREDENTIAL_0123456abc"
    rows = [{
        "RuleID": "github-pat", "File": "src/config.py", "Commit": "a" * 40,
        "StartLine": 7, "StartColumn": 2, "Secret": fake,
    }]
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(rows).encode())
    return ["scan", str(repo)], fake


def test_scan_only_entry_point(scan, capsys):
    command, fake = scan
    assert cli.main([*command, "--format", "json"]) == 1
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert report["schema_version"] == 2
    first = report["findings"][0]
    assert first["provider"]["id"] == "github"
    assert first["activity"]["state"] == "unknown"
    assert first["location"]["file"] == "src/config.py"
    assert fake not in raw


@pytest.mark.parametrize("flag", [
    "--review", "--reviews", "--reviewed-only", "--save-reviews",
    "--live-check", "--alert-evidence", "--alert-trust",
])
def test_legacy_scan_flags_are_rejected(flag):
    parser = cli.build_parser()
    with pytest.raises(SystemExit) as error:
        parser.parse_args(["scan", ".", flag, *(
            ["unused.json"] if flag in {"--reviews", "--save-reviews", "--alert-evidence", "--alert-trust"} else []
        )])
    assert error.value.code == 2


def test_scan_will_not_overwrite_provider_config(scan, tmp_path, capsys):
    command, _ = scan
    config = tmp_path / "provider.json"
    config.write_text('{"version":1,"connections":[]}', encoding="utf-8")
    original = config.read_bytes()
    assert cli.main([*command, "--provider-config", str(config), "--output", str(config)]) == 2
    assert config.read_bytes() == original
    assert "overwrite" in capsys.readouterr().err.lower()


@pytest.mark.parametrize("rule", ["cloudflare-api-key", "generic-api-key"])
def test_single_scan_looks_up_linked_key_without_sending_secret(scan, monkeypatch, tmp_path, capsys, rule):
    command, _ = scan
    fake = "synthetic-cloudflare-credential-never-for-auth"
    rows = [{
        "RuleID": rule, "File": "tests/demo.txt", "Commit": "a" * 40,
        "StartLine": 7, "Secret": fake,
    }]
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(rows).encode())
    test_key = bytes(range(32))
    monkeypatch.setenv("GAWBLIN_TEST_BINDING_KEY", test_key.hex())
    binding = Binding("cloudflare", "cloudflare-account-token", "test-account", "inventory-id", "")
    config = tmp_path / "lookup.json"
    config.write_text(json.dumps({
        "version": 1, "fingerprint_key_env": "GAWBLIN_TEST_BINDING_KEY",
        "connections": [{"provider": "cloudflare", "scope": "test-account", "identity": "env:TEST_READER"}],
        "bindings": [{
            "provider": binding.provider, "credential_type": binding.credential_type,
            "scope": binding.scope, "identifier": binding.identifier,
            "fingerprint": binding_fingerprint(fake, binding, test_key),
        }],
    }), encoding="utf-8")
    calls = []

    def read_metadata(operation, params, connection):
        calls.append(operation)
        assert fake not in repr(params)
        assert connection.identity == "env:TEST_READER"
        return {"success": True, "result": {"id": "inventory-id", "status": "active"}}

    monkeypatch.setattr(cli, "default_adapters", lambda: {"cloudflare": CloudflareAdapter(read_metadata)})
    assert cli.main([*command, "--provider-config", str(config), "--format", "json"]) == 1
    raw = capsys.readouterr().out
    first = json.loads(raw)["findings"][0]
    assert first["activity"]["state"] == "active"
    assert first["activity"]["match_quality"] == "credential-linked"
    assert first["severity"]["level"] == "high"
    assert first["provider"]["basis"] == "provider-record"
    assert first["provider"]["id"] == "cloudflare"
    assert len(calls) == 1
    assert all(value not in raw for value in (fake, test_key.hex(), "inventory-id"))
    monkeypatch.setenv("TEST_READER", fake)
    calls.clear()
    assert cli.main([*command, "--provider-config", str(config), "--format", "json"]) == 1
    raw = capsys.readouterr().out
    first = json.loads(raw)["findings"][0]
    assert first["activity"]["state"] == "unknown"
    assert first["activity"]["reason"] == "management-identity-overlaps-finding"
    assert calls == []
    assert fake not in raw
