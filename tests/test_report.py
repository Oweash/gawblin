"""Tests for the report module (Task 7, M3).

Tests Markdown/JSON rendering, exit-code logic, and R1 compliance
(no full secret in output).
"""

import json

from gawblin.parser import Finding
from gawblin.providers import Provider
from gawblin.report import exit_code, prepare_findings, render_json, render_markdown


def _make_provider(
    name,
    prefixes=None,
    rule_ids=None,
    rotation_steps=None,
    console_url="",
    last_verified="2026-12-10",
):
    return Provider(
        name=name,
        rule_ids=rule_ids or [],
        prefixes=prefixes or [],
        console_url=console_url,
        rotation_steps=rotation_steps or ["step1", "step2", "step3", "step4"],
        live_check=None,
        last_verified=last_verified,
        source_urls=[],
    )


def _make_finding(secret="abcd****", provider_name="github", rule_id="ghp-token", **overrides):
    data = {
        "rule_id": rule_id,
        "file": "src/config.py",
        "start_line": 42,
        "commit": "a1b2c3d",
        "fingerprint": "fp123",
        "secret_masked": secret,
        "provider": provider_name,
        "in_history_only": False,
        "secret": "ghp_abcd1234" if provider_name == "github" else secret[:-4] + "987654321",
    }
    data.update(overrides)
    return Finding(**data)


def test_markdown_includes_finding_fields():
    providers = {"github": _make_provider("github", ["ghp_"], console_url="https://github.com/settings/tokens")}
    finding = _make_finding()
    output = render_markdown(prepare_findings([finding], providers))
    assert "github" in output
    assert "ghp-token" in output
    assert "src/config.py" in output
    assert "42" in output
    assert "ghp_****" in output


def test_markdown_includes_commit_when_present():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding(commit="a1b2c3d")
    output = render_markdown(prepare_findings([finding], providers))
    assert "a1b2c3d" in output


def test_markdown_omits_commit_when_none():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding(commit=None)
    output = render_markdown(prepare_findings([finding], providers))
    assert "Commit:" not in output


def test_markdown_includes_rotation_steps():
    providers = {"github": _make_provider("github", ["ghp_"], rotation_steps=["revoke", "generate", "update", "confirm"])}
    finding = _make_finding()
    output = render_markdown(prepare_findings([finding], providers))
    assert "revoke" in output
    assert "generate" in output
    assert "update" in output
    assert "confirm" in output


def test_markdown_includes_console_url_and_last_verified():
    providers = {"github": _make_provider("github", ["ghp_"], console_url="https://github.com/settings/tokens", last_verified="2026-12-10")}
    finding = _make_finding()
    output = render_markdown(prepare_findings([finding], providers))
    assert "https://github.com/settings/tokens" in output
    assert "2026-12-10" in output


def test_markdown_includes_confidence():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding()
    output = render_markdown(prepare_findings([finding], providers))
    assert "high" in output or "low" in output


def test_markdown_includes_disclaimer():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding()
    output = render_markdown(prepare_findings([finding], providers))
    assert "rewriting history does not make an exposed key safe" in output
    assert "rotate the key" in output


def test_markdown_unknown_provider():
    providers = {}
    finding = _make_finding(provider_name=None)
    output = render_markdown(prepare_findings([finding], providers))
    assert "unknown" in output.lower() or "unclassified" in output.lower()


def test_markdown_no_full_secret():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding(secret_masked="abcd****", secret="abcd1234567890efgh")
    output = render_markdown(prepare_findings([finding], providers))
    assert "abcd1234567890efgh" not in output


def test_json_has_finding_fields():
    providers = {"github": _make_provider("github", ["ghp_"], console_url="https://github.com/settings/tokens")}
    finding = _make_finding()
    output = render_json(prepare_findings([finding], providers))
    data = json.loads(output)
    assert len(data["findings"]) == 1
    f = data["findings"][0]
    assert f["provider"] == "github"
    assert f["rule_id"] == "ghp-token"
    assert f["file"] == "src/config.py"
    assert f["line"] == 42
    assert f["secret_masked"] == "ghp_****"


def test_json_has_summary_block():
    providers = {"github": _make_provider("github", ["ghp_"]), "aws": _make_provider("aws", ["AKIA"])}
    f1 = _make_finding(provider_name="github")
    f2 = _make_finding(provider_name="aws", secret="AKIA****")
    output = render_json(prepare_findings([f1, f2], providers))
    data = json.loads(output)
    assert "summary" in data
    assert data["summary"]["by_provider"]["github"] == 1
    assert data["summary"]["by_provider"]["aws"] == 1


def test_json_no_full_secret():
    providers = {"github": _make_provider("github", ["ghp_"])}
    finding = _make_finding(secret_masked="abcd****", secret="abcd1234567890efgh")
    output = render_json(prepare_findings([finding], providers))
    assert "abcd1234567890efgh" not in output


def test_exit_code_zero_for_no_findings():
    assert exit_code([]) == 0


def test_exit_code_one_for_findings():
    finding = _make_finding()
    assert exit_code(prepare_findings([finding], {})) == 1


def test_exit_code_one_for_multiple_findings():
    f1 = _make_finding()
    f2 = _make_finding(secret="sk_****", provider_name="stripe")
    assert exit_code(prepare_findings([f1, f2], {})) == 1
