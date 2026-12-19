"""Native gates for positive corpus validity and provider-level benchmark scoring."""

import base64
import hashlib
import json
import re

import pytest

from benchmark.make_corpus import build_repo, fixture_git
from benchmark.score import compute_metrics, parse_gitleaks, scan


def test_aws_corpus_uses_access_key_id_alphabet(lab, require_tool):
    """Hex-only suffix generation can produce invalid AWS access key identifiers."""
    require_tool("git")
    repo, _ = build_repo(lab.scratch, 1)
    value = (repo / "current.cfg").read_text(encoding="ascii").split('"')[1]
    valid = bool(re.fullmatch(r"AKIA[A-Z2-7]{16}", value))
    assert valid, "AWS positive fixture must use the access key ID alphabet"


@pytest.mark.parametrize("index", range(4), ids=["github", "aws", "stripe", "slack"])
def test_positive_corpus_detected_at_current_and_historical_locations(lab, require_tool, index):
    """Malformed positives or missing rule aliases must fail before benchmark timing."""
    require_tool("git")
    require_tool("gitleaks")
    repo, truth = build_repo(lab.scratch, index)
    for tool in ("gawblin", "gitleaks"):
        metrics = compute_metrics(scan(tool, repo, truth), truth, locations=True)
        assert metrics["true_positives"] == 2, tool
        assert metrics["false_negatives"] == 0, tool
        assert metrics["false_positives"] == 0, tool


def test_legacy_slack_rule_matches_provider_without_reclassifying_unknown_rules():
    """The legacy Slack detector is a Slack location; unrelated rules remain unknown."""
    common = {"File": "current.cfg", "StartLine": 2, "Commit": "a" * 40}
    report = [{**common, "RuleID": "slack-legacy-bot-token"},
              {**common, "RuleID": "generic-api-key"}]
    found = parse_gitleaks(json.dumps(report).encode(), 10, "r1")
    assert [row["provider"] for row in found] == ["slack", "unknown"]


def test_malformed_aws_identifier_is_not_a_positive_detection(lab, require_tool):
    """Fixing the corpus must not turn an invalid AWS identifier into a finding."""
    require_tool("git")
    require_tool("gitleaks")
    repo = lab.repo
    fixture_git(repo, "init", "--quiet", "--initial-branch=main", "--template=", lab=lab.scratch)
    suffix = base64.b32encode(hashlib.sha256(b"invalid AWS benchmark control").digest()).decode()[:15] + "0"
    value = "AKIA" + suffix
    (repo / "invalid.cfg").write_text('value = "' + value + '"\n', encoding="ascii")
    fixture_git(repo, "add", "--", "invalid.cfg", lab=lab.scratch)
    fixture_git(repo, "commit", "-qm", "Add malformed synthetic control", lab=lab.scratch)
    for tool in ("gawblin", "gitleaks"):
        assert scan(tool, repo, []) == [], tool
