"""Exercise severity and report structure using synthetic provider metadata."""

import json
from types import SimpleNamespace

import pytest

from gawblin.triage import FindingContext, assess_severity


@pytest.mark.parametrize(("path", "exposure", "fixture", "confidence", "state", "match", "priority", "reason"), [
    ("tests/token.py", "unknown", True, "low", "active", "credential-linked", "high", "provider-record-active"),
    ("tests/token.py", "unknown", True, "low", "active", "identifier-only", "low", "likely-fixture"),
    ("tests/token.py", "public", True, "low", "unknown", "none", "medium", "likely-fixture"),
    ("docs/token.md", "unknown", True, "high", "unknown", "none", "medium", "likely-fixture"),
    ("src/token.py", "unknown", False, "high", "inactive", "credential-linked", "medium", "provider-record-inactive"),
    ("src/token.py", "private", False, "low", "inactive", "credential-linked", "low", "provider-record-inactive"),
    (".github/workflows/token.yml", "unknown", False, "low", "unknown", "none", "high", "deployment-context"),
    ("config/production.yml", "unknown", True, "low", "unknown", "none", "high", "deployment-context"),
    ("src/token.py", "unknown", False, "high", "unknown", "none", "high", "high-confidence"),
    ("src/token.py", "shared", False, "low", "unknown", "none", "medium", "shared-exposure"),
    ("tests/token.py", "private", False, "low", "unknown", "none", "low", "low-confidence-test"),
    ("src/token.py", "private", False, "low", "unknown", "none", "medium", "needs-review"),
])
def test_severity_precedence(path, exposure, fixture, confidence, state, match, priority, reason):
    result = assess_severity(
        FindingContext(path, exposure, fixture),
        SimpleNamespace(confidence=confidence),
        SimpleNamespace(state=state, match_quality=match),
    )
    assert (result.priority, result.reason) == (priority, reason)


def test_context_fixture_requires_marker_and_example_path():
    assert FindingContext.from_finding("tests/a.py", "ghp_testmessage_FAKE", "private").likely_fixture
    assert not FindingContext.from_finding("src/a.py", "ghp_testmessage_FAKE", "private").likely_fixture
    assert not FindingContext.from_finding("tests/a.py", "ghp_unmarked_FAKE", "private").likely_fixture


def test_report_v2_markdown_and_json_agree(monkeypatch):
    from gawblin import report
    from gawblin.parser import parse_report
    from gawblin.provider_status import ProviderConfig

    detected = parse_report(json.dumps([{
        "RuleID": "github-pat", "File": file, "Commit": "a" * 40,
        "StartLine": 8, "StartColumn": 3, "Secret": "ghp_testmessage_FAKE_SYNTHETIC_" + str(index),
    } for index, file in enumerate(("src/z.py", "tests/a.py", "src/a.py"))]).encode())
    from gawblin.provider_status import KeyReference

    monkeypatch.setattr(
        report, "resolve_key_reference",
        lambda finding, detection, config: KeyReference("github", "github-pat", "test", finding.file),
    )
    statuses = {
        "src/z.py": SimpleNamespace(state="unknown", reason="no-match", observed_at=None, source=None, match_quality="none"),
        "tests/a.py": SimpleNamespace(
            state="active", reason="record-active", observed_at="2026-12-13T00:00:00Z",
            source="mock-provider", match_quality="credential-linked",
        ),
        "src/a.py": SimpleNamespace(
            state="inactive", reason="record-disabled", observed_at="2026-12-13T00:00:00Z",
            source="mock-provider", match_quality="credential-linked",
        ),
    }
    monkeypatch.setattr(report, "lookup_status", lambda candidate, config, adapters: statuses[candidate.identifier])
    result = report.prepare_scan_report(detected, ProviderConfig(()), {}, exposure="public", priority="all")
    raw = report.render_scan_json(result)
    data = json.loads(raw)
    assert data["schema_version"] == 2
    assert data["summary"]["total"] == 3 and data["summary"]["displayed"] == 3
    assert [item["location"]["file"] for item in data["findings"]] == ["tests/a.py", "src/z.py", "src/a.py"]
    assert data["findings"][0]["activity"]["match_quality"] == "credential-linked"
    assert data["findings"][0]["provider"]["basis"] == "provider-record"
    assert data["findings"][0]["severity"] == {"level": "high", "reason": "provider-record-active", "context": "test"}
    assert all(set(item) == {
        "finding_id", "location", "detection", "provider", "activity", "severity", "remediation", "secret_masked",
    } for item in data["findings"])
    markdown = report.render_scan_markdown(result)
    assert markdown.index("tests/a.py") < markdown.index("src/z.py") < markdown.index("src/a.py")
    assert "### Location" in markdown and "### Detection and provider" in markdown
    assert "### Activity" in markdown and "### Remediation" in markdown
    assert "provider-record-active" in markdown
    assert all(item.secret not in raw + markdown for item in detected)


def test_report_v2_filters_after_full_scan_and_sanitizes_metadata(monkeypatch):
    from gawblin import report
    from gawblin.parser import parse_report
    from gawblin.provider_status import ProviderConfig

    value = "ghp_FakeSecretForMetadata_0123456789"
    detected = parse_report(json.dumps([{
        "RuleID": "github-pat", "File": "src/config.py", "Commit": "b" * 40,
        "StartLine": 1, "Secret": value,
    }]).encode())
    from gawblin.provider_status import KeyReference

    monkeypatch.setattr(report, "resolve_key_reference", lambda *args: KeyReference("github", "github-pat", "test", "key"))
    monkeypatch.setattr(report, "lookup_status", lambda *args: SimpleNamespace(
        state="active", reason="record-active", observed_at="2026-12-13T00:00:00Z",
        source=value, match_quality="credential-linked",
    ))
    result = report.prepare_scan_report(detected, ProviderConfig(()), {}, exposure="private", priority="low")
    data = json.loads(report.render_scan_json(result))
    assert data["summary"]["total"] == 1 and data["summary"]["displayed"] == 0
    assert data["findings"] == []
    unfiltered = report.prepare_scan_report(detected, ProviderConfig(()), {}, exposure="private", priority="all")
    raw = report.render_scan_json(unfiltered)
    item, = json.loads(raw)["findings"]
    assert item["activity"]["state"] == "unknown"
    assert item["provider"]["basis"] == "pattern"
    assert value not in raw + report.render_scan_markdown(unfiltered)


def test_ambiguous_findings_never_request_provider_status(monkeypatch):
    from gawblin import report
    from gawblin.parser import parse_report

    record = {
        "RuleID": "github-pat", "File": "src/repeated.py", "Commit": "c" * 40,
        "StartLine": 2, "StartColumn": 3, "Secret": "ghp_example_FAKE_value123",
    }
    detected = parse_report(json.dumps([record, {**record, "Secret": "ghp_example_FAKE_value456"}]).encode())
    monkeypatch.setattr(report, "lookup_status", lambda *args: pytest.fail("ambiguous finding was sent for lookup"))
    data = json.loads(report.render_scan_json(report.prepare_scan_report(detected, None, {})))
    assert len(data["findings"]) == 2
    assert all(item["finding_id"] is None for item in data["findings"])
    assert all(item["activity"]["state"] == "unknown" for item in data["findings"])
    assert all(item["provider"]["basis"] == "pattern" for item in data["findings"])


def test_finding_without_commit_cannot_receive_provider_activity(monkeypatch):
    from gawblin import report
    from gawblin.parser import parse_report

    detected = parse_report(json.dumps([{
        "RuleID": "generic-api-key", "File": "tests/no_commit.py", "StartLine": 1,
        "Secret": "FAKE_OpaqueValue_no_commit_012345",
    }]).encode())
    monkeypatch.setattr(report, "lookup_status", lambda *args: pytest.fail("finding without ID was sent for lookup"))
    data = json.loads(report.render_scan_json(report.prepare_scan_report(detected, None, {})))
    item, = data["findings"]
    assert item["finding_id"] is None
    assert item["activity"]["state"] == "unknown"
    assert item["severity"] == {"level": "low", "reason": "low-confidence-test", "context": "test"}


def test_generic_match_reports_unknown_provider_and_retains_location():
    from gawblin import report
    from gawblin.parser import parse_report

    detected = parse_report(json.dumps([{
        "RuleID": "generic-api-key", "File": "src/generic.py", "Commit": "d" * 40,
        "StartLine": 11, "Secret": "FAKE_OpaqueTestingValue123",
    }]).encode())
    data = json.loads(report.render_scan_json(report.prepare_scan_report(detected, None, {})))
    item, = data["findings"]
    assert item["provider"] == {"id": None, "name": "Unknown", "basis": "unknown"}
    assert item["activity"]["state"] == "unknown"
    assert item["location"]["line"] == 11


def test_repeated_exact_key_uses_one_lookup_per_scan(monkeypatch):
    from gawblin import report
    from gawblin.parser import parse_report
    from gawblin.provider_status import KeyReference, ProviderConfig, ProviderStatus

    detected = parse_report(json.dumps([{
        "RuleID": "github-pat", "File": file, "Commit": "e" * 40,
        "StartLine": 1, "Secret": "ghp_example_FAKE_shared_0123456789",
    } for file in ("src/first.py", "src/second.py")]).encode())
    candidate = KeyReference("github", "github-pat", "test-account", "test-key", "credential-linked")
    monkeypatch.setattr(report, "resolve_key_reference", lambda *args: candidate)
    calls = []

    def lookup(*args):
        calls.append(args[0])
        return ProviderStatus("active", "record-active", "2026-12-13T00:00:00Z", "mock", "credential-linked")

    monkeypatch.setattr(report, "lookup_status", lookup)
    report.prepare_scan_report(detected, ProviderConfig(()), {})
    assert calls == [candidate]
    report.prepare_scan_report(detected, ProviderConfig(()), {})
    assert calls == [candidate, candidate]
