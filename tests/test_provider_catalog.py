import json

import pytest

from gawblin import cli


def test_exact_rule_hint_is_display_only_and_generic_stays_unknown(monkeypatch, tmp_path, capsys):
    records = [{
        "RuleID": rule, "File": f"src/{index}.py", "Commit": "a" * 40,
        "StartLine": 5, "Secret": "synthetic-opaque-test-value",
    } for index, rule in enumerate(("gitlab-pat", "jwt", "gitlab-pat-custom", "openai-api-key"))]
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(records).encode())
    command = ["scan", str(tmp_path)]
    assert cli.main([*command, "--format", "json"]) == 1
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert result["summary"]["total"] == 4
    assert [item["provider"]["basis"] for item in result["findings"]] == [
        "pattern", "unknown", "unknown", "pattern",
    ]
    assert not any(item["remediation"]["steps"] for item in result["findings"])
    assert "synthetic-opaque-test-value" not in raw
    assert cli.main(command) == 1
    markdown = capsys.readouterr().out
    assert markdown.index("## Scope and summary") < markdown.index("### Finding")
    assert markdown.index("### Location") < markdown.index("### Detection and provider")
    assert "GitLab" in markdown and "pattern" in markdown


def test_catalog_is_packaged_and_accounts_for_pinned_rules():
    from gawblin.detection import _registry, provider_display_name

    catalog = _registry()["rules"]
    assert len(catalog) == 222
    assert catalog["jwt"] is None
    assert provider_display_name(catalog["gitlab-pat"]) == "GitLab"


@pytest.mark.parametrize("rules", [
    '{"jwt":null,"jwt":null}',
    '{"jwt":"missing-provider"}',
])
def test_catalog_rejects_duplicate_keys_and_unknown_provider_references(rules):
    from gawblin.detection import parse_registry

    registry = json.dumps({
        "version": 1, "providers": {"known": "Known"}, "local_rules": {},
        "provider_overrides": {}, "prefixes": [],
    })
    with pytest.raises(ValueError):
        parse_registry(registry[:-1] + ',"rules":' + rules + "}")
