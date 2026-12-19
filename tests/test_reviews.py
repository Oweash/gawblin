import json

import pytest

from gawblin import cli
from gawblin.parser import parse_report
from gawblin.report import prepare_findings
from gawblin.review import ReviewError, load_reviews

_FAKE = "ghp_DEMO_FixtureValue0123456789"


@pytest.fixture
def scan(monkeypatch, tmp_path):
    detected = [{
        "RuleID": "github-pat", "File": "src/config.py", "Commit": "a" * 40,
        "StartLine": 12, "StartColumn": 4, "Secret": _FAKE,
    }]
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(detected).encode())
    return ["scan", str(tmp_path)], detected


@pytest.mark.parametrize(("credential", "activity", "source"), [
    ("confirmed-credential", "inactive", "provider-record"),
    ("confirmed-credential", "active", "provider-record"),
    ("false-positive", "unknown", "code-review"),
])
def test_review_distinguishes_credential_and_activity(scan, tmp_path, capsys, credential, activity, source):
    command, _ = scan
    assert cli.main([*command, "--format", "json"]) == 1
    initial = json.loads(capsys.readouterr().out)["findings"][0]
    assert initial["activity"]["state"] == "unknown"
    assert initial["location"]["column"] == 4
    finding_id = initial["finding_id"]
    reviews = tmp_path / "reviews.json"
    reviews.write_text(json.dumps({finding_id: {
        "credential_status": credential, "activity_status": activity,
        "evidence": {"source": source, "observed_on": "2026-12-13", "reference": 42},
    }}), encoding="utf-8")
    records = load_reviews(str(reviews))
    raw_findings = parse_report(cli.run_gitleaks(command[1]))
    item = prepare_findings(raw_findings, {}, reviews=records)[0]
    assert item.finding_id == finding_id
    assert item.credential_status == credential
    assert item.activity_status == activity
    assert item.review_evidence.reference == 42
    assert _FAKE not in repr(item)


@pytest.mark.parametrize(
    "case", ["no-evidence", "no-provider", "stale", "duplicate", "ambiguous", "unsafe-evidence"],
)
def test_invalid_review_fails_without_writing_report(scan, tmp_path, capsys, case):
    command, detected = scan
    assert cli.main([*command, "--format", "json"]) == 1
    identifier = json.loads(capsys.readouterr().out)["findings"][0]["finding_id"]
    record = {
        "credential_status": "confirmed-credential", "activity_status": "active",
        "evidence": {"source": "provider-record", "observed_on": "2026-12-13"},
    }
    if case == "no-evidence":
        del record["evidence"]
    if case == "no-provider":
        record["evidence"]["source"] = "code-review"
    if case == "stale":
        identifier = "f" * 64
    if case == "ambiguous":
        detected.append({**detected[0], "Secret": _FAKE + "second"})
    if case == "unsafe-evidence":
        detected.append({**detected[0], "StartLine": 13, "Secret": "42"})
        record["evidence"]["reference"] = 42
    data = json.dumps({identifier: record})
    if case == "duplicate":
        data = data[:-1] + "," + data[1:]
    sidecar = tmp_path / "reviews.json"
    sidecar.write_text(data, encoding="utf-8")
    with pytest.raises(ReviewError) as caught:
        prepare_findings(parse_report(cli.run_gitleaks(command[1])), {}, reviews=load_reviews(str(sidecar)))
    assert _FAKE not in str(caught.value)


def test_same_line_matches_get_stable_ids_by_column(scan, capsys):
    command, detected = scan
    detected.append({**detected[0], "StartColumn": 20, "Secret": _FAKE + "second"})
    assert cli.main([*command, "--format", "json"]) == 1
    first = json.loads(capsys.readouterr().out)["findings"]
    detected.reverse()
    assert cli.main([*command, "--format", "json"]) == 1
    second = json.loads(capsys.readouterr().out)["findings"]
    ids = [finding["finding_id"] for finding in first]
    assert len(set(ids)) == 2
    assert ids == [finding["finding_id"] for finding in second]
