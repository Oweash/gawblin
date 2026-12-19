import json

import pytest

from gawblin import cli


@pytest.mark.parametrize(("file", "token", "exposure", "priority", "context", "reason"), [
    ("tests/test_messages.py", "ghp_testmessage_0123456789", "unknown", "medium", "test", "likely-fixture"),
    ("tests/test_messages.py", "ghp_SyntheticLookalike0123456", "unknown", "high", "test", "high-confidence"),
    ("src/messages.py", "ghp_testmessage_0123456789", "unknown", "high", "application", "high-confidence"),
    (".github/workflows/deploy.yml", "generic-matching-value", "unknown", "high", "ci", "deployment-context"),
    ("config/production.yml", "generic-matching-value", "unknown", "high", "deployment", "deployment-context"),
    (".env.production", "generic-matching-value", "unknown", "high", "deployment", "deployment-context"),
    ("config/prod/service.yml", "generic-matching-value", "unknown", "high", "deployment", "deployment-context"),
    ("docs/example.txt", "generic-matching-value", "public", "medium", "documentation", "public-exposure"),
])
def test_priority_uses_evidence_and_repository_context(
    monkeypatch, tmp_path, capsys, file, token, exposure, priority, context, reason,
):
    _scanner(monkeypatch, file, token)
    args = ["scan", str(tmp_path), "--repository-exposure", exposure]
    assert cli.main([*args, "--format", "json"]) == 1
    raw = capsys.readouterr().out
    result = json.loads(raw)
    item, = result["findings"]
    expected_reason = "shared-exposure" if reason == "public-exposure" else reason
    assert (item["severity"]["level"], item["severity"]["context"], item["severity"]["reason"]) == (
        priority, context, expected_reason,
    )
    assert item["activity"]["state"] == "unknown"
    assert result["scope"]["repository_exposure"] == exposure
    assert token not in raw
    assert cli.main(args) == 1
    report = capsys.readouterr().out
    assert f"Severity — ` {priority} `" in report and expected_reason in report and token not in report


@pytest.mark.parametrize(("credential", "activity", "source", "priority", "reason"), [
    ("confirmed-credential", "active", "provider-record", "high", "recorded-activity"),
    ("confirmed-credential", "inactive", "provider-record", "medium", "recorded-inactive"),
    ("false-positive", "unknown", "code-review", "low", "reviewed-false-positive"),
])
def test_maintainer_evidence_overrides_fixture_heuristics(
    monkeypatch, tmp_path, capsys, credential, activity, source, priority, reason,
):
    _scanner(monkeypatch, "tests/test_messages.py", "ghp_testmessage_0123456789")
    from pathlib import Path

    from gawblin.parser import parse_report
    from gawblin.providers import load_providers
    from gawblin.report import prepare_findings
    from gawblin.review import load_reviews

    detected = parse_report(cli.run_gitleaks(str(tmp_path)))
    providers = load_providers(str(Path(cli.PROVIDERS_DIR)))
    first, = prepare_findings(detected, providers)
    reviews = tmp_path / "reviews.json"
    reviews.write_text(json.dumps({first.finding_id: {
        "credential_status": credential, "activity_status": activity,
        "evidence": {"source": source, "observed_on": "2026-12-13"},
    }}), encoding="utf-8")
    again, = prepare_findings(detected, providers, reviews=load_reviews(str(reviews)))
    assert (again.priority, again.priority_reason) == (priority, reason)
    assert again.activity_status == activity
    assert again.finding_id == first.finding_id


def _scanner(monkeypatch, file, token):
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps([{
        "RuleID": "generic-api-key", "File": file, "Commit": "a" * 40,
        "StartLine": 10, "StartColumn": 5, "Secret": token,
    }]).encode())
