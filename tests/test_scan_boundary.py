"""Offline regression tests for the scanner and report boundary."""

import io
import json
import os
import subprocess
import sys
from dataclasses import asdict
from unittest.mock import Mock

import pytest

from gawblin import _scanner_worker, scanner
from gawblin._worker import WorkerError, WorkerResult
from gawblin.cli import main
from gawblin.parser import parse_report
from gawblin.providers import Provider
from gawblin.redact import mask_secret
from gawblin.report import prepare_findings, render_json, render_markdown


def row(secret, **fields):
    return {
        "RuleID": "generic-api-key",
        "File": "src/config.py",
        "StartLine": 2,
        "Commit": "a" * 40,
        "Fingerprint": "reference",
        "Secret": secret,
        **fields,
    }


def payload(*rows):
    return json.dumps(rows).encode("utf-8")


@pytest.fixture
def git_redirects(lab, monkeypatch):
    redirected = lab.scratch / "other-repo"
    variables = {
        "GIT_DIR": str(redirected / ".git"),
        "GIT_COMMON_DIR": str(redirected / ".git"),
        "GIT_WORK_TREE": str(redirected),
        "GIT_INDEX_FILE": str(redirected / ".git" / "index"),
        "GIT_OBJECT_DIRECTORY": str(redirected / ".git" / "objects"),
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(redirected / ".git" / "objects"),
        "GIT_NAMESPACE": "other",
        "GIT_CONFIG": str(redirected / ".git" / "config"),
        "GIT_CONFIG_GLOBAL": str(redirected / ".git" / "config"),
        "GIT_CONFIG_SYSTEM": str(redirected / ".git" / "config"),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.worktree",
        "GIT_CONFIG_VALUE_0": str(redirected),
        "GIT_CONFIG_PARAMETERS": f"'core.worktree'='{redirected}'",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM": "1",
    }
    for key, value in variables.items():
        monkeypatch.setenv(key, value)

    def verify(env):
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CEILING_DIRECTORIES"] == str(lab.root)
        assert env["GIT_ALLOW_PROTOCOL"] == ""
        assert env["GIT_NO_LAZY_FETCH"] == "1"
        assert env["GIT_NO_REPLACE_OBJECTS"] == "1"
        assert env["GIT_OPTIONAL_LOCKS"] == "0"
        assert not (variables.keys() - {"GIT_CONFIG_GLOBAL"}) & env.keys()

    return verify


def test_cli_precheck_rejects_the_requested_non_repository(lab, monkeypatch, git_redirects):
    def git(argv, *, env, stderr, **kwargs):
        assert argv == ["git", "-C", str(lab.scratch), "rev-parse", "--is-inside-work-tree"]
        assert stderr == subprocess.DEVNULL
        git_redirects(env)
        return subprocess.CompletedProcess(argv, 128, stdout=b"")

    scan = Mock()
    monkeypatch.setattr(subprocess, "run", git)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", scan)
    assert main(["scan", str(lab.scratch)]) == 2
    scan.assert_not_called()


def test_scanner_worker_scans_from_the_requested_directory(lab, monkeypatch, git_redirects):
    executable = lab.root / "gitleaks.exe"

    def gitleaks(argv, *, env, stdout, stderr, **kwargs):
        assert argv[0] == str(executable)
        assert stderr == subprocess.DEVNULL
        git_redirects(env)
        stdout.write(b"8.30.1\n" if argv[1] == "version" else b"[]")
        if argv[1] != "version":
            assert argv[1] == "git"
            assert argv[-2:] == ["--", "."]
        return subprocess.CompletedProcess(argv, 0)

    def transport(argv, request, *, cwd, **kwargs):
        assert cwd == lab.repo
        output = io.BytesIO()
        with monkeypatch.context() as worker:
            worker.setattr(sys, "argv", argv[3:])
            worker.setattr(sys, "stdin", Mock(buffer=io.BytesIO(b"\x01" + request)))
            worker.setattr(sys, "stdout", Mock(buffer=output))
            status = _scanner_worker.main()
        return WorkerResult(status, output.getvalue())

    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(executable))
    monkeypatch.setattr(scanner, "run_worker", transport)
    monkeypatch.setattr(subprocess, "run", gitleaks)
    assert scanner.run_gitleaks(str(lab.repo)) == b"[]"


@pytest.mark.parametrize("status", [1, 126])
def test_tool_error_cannot_accept_complete_partial_report(status, lab, monkeypatch):
    key = lab.fake_token("AKIA", 16)
    tool = Mock(side_effect=[WorkerResult(0, b"8.30.1\n"), WorkerResult(status, payload(row(key)))])
    monkeypatch.setattr(scanner, "_invoke_tool", tool, raising=False)
    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(lab.root / "gitleaks.exe"))
    with pytest.raises(scanner.ScannerError, match="Gitleaks scan failed") as caught:
        scanner.run_gitleaks(str(lab.repo))
    assert caught.value.__context__ is None
    assert tool.call_count == 2


@pytest.mark.parametrize("status,data", [
    (0, b"[{}]"), (10, b"[]"), (10, b"[{"), (0, b"null"), (0, b"\xff"),
])
def test_scanner_rejects_bad_payload(status, data, lab, monkeypatch):
    tool = Mock(side_effect=[WorkerResult(0, b"8.30.1\n"), WorkerResult(status, data)])
    monkeypatch.setattr(scanner, "_invoke_tool", tool, raising=False)
    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(lab.root / "gitleaks.exe"))
    with pytest.raises(scanner.ScannerError, match="invalid Gitleaks report") as caught:
        scanner.run_gitleaks(str(lab.repo))
    assert caught.value.__context__ is None


@pytest.mark.parametrize("reason", ["launch", "timeout", "output_limit"])
def test_scanner_transport_failure_is_fixed(reason, lab, monkeypatch):
    tool = Mock(side_effect=[WorkerResult(0, b"8.30.1\n"), WorkerError(reason)])
    monkeypatch.setattr(scanner, "_invoke_tool", tool, raising=False)
    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(lab.root / "gitleaks.exe"))
    with pytest.raises(scanner.ScannerError) as caught:
        scanner.run_gitleaks(str(lab.repo))
    assert caught.value.__context__ is None


def test_four_character_secret_is_fully_masked(lab):
    key = lab.fake_token("", 4)
    if mask_secret(key) != "****":
        pytest.fail("the mask retains a four-character value", pytrace=False)


@pytest.mark.parametrize("field,value", [("StartLine", True), ("StartLine", -1),
                                         ("File", []), ("Fingerprint", 4)])
def test_parser_rejects_wrong_field_type(field, value, lab):
    key = lab.fake_token("unknown_", 12)
    with pytest.raises(ValueError, match="invalid Gitleaks report") as caught:
        parse_report(payload(row(key, **{field: value})))
    lab.require_safe_evidence(str(caught.value), repr(caught.value))
    assert caught.value.__context__ is None


def test_report_sanitizes_metadata_across_findings(monkeypatch, capsys, lab):
    github = lab.fake_token("ghp_example_", 15)
    unknown = lab.fake_token("", 4)
    public = lab.fake_token("pk_test_", 15)
    raw_payload = payload(
        row(github, File=f"src/{unknown}/config.py"),
        row(unknown, File="src/safe.py", RuleID=github, Fingerprint=public),
        row(public),
    )
    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda path: True)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda *args: raw_payload)
    result = main(["scan", str(lab.repo), "--format", "json"])
    captured = capsys.readouterr()
    lab.require_safe_evidence(captured.out, captured.err)
    assert result == 1
    assert captured.err == ""
    findings = json.loads(captured.out)["findings"]
    assert len(findings) == 2
    known = next(entry for entry in findings if entry["provider"]["id"] == "github")
    other = next(entry for entry in findings if entry["provider"]["id"] is None)
    assert known["detection"]["confidence"] == "low"
    assert known["remediation"]["steps"]
    assert other["secret_masked"] == "****"
    assert other["location"]["file"] == "src/safe.py"
    assert not (lab.repo / ".gawblin-report.json").exists()


def test_only_sanitized_public_objects_reach_both_renderers(lab):
    secret = lab.fake_token("ghp_", 20)
    prefix = lab.fake_token("TOK", 1)
    colliding_secret = lab.fake_token(prefix, 16)
    commit = lab.fake_token("", 40, "0123456789abcdef")
    provider = Provider(
        name="github", rule_ids=["TODO-VERIFY"], prefixes=["ghp_"],
        console_url=f"https://github.com/{secret}",
        rotation_steps=[f"remove {secret}", "revoke the old credential"],
        last_verified=colliding_secret,
        live_check=None, source_urls=[],
    )
    safe = prepare_findings(parse_report(payload(
        row(secret, File=f"conf/{colliding_secret}", Commit=commit, Fingerprint=prefix),
        row(prefix, File="safe.txt"),
        row(colliding_secret, RuleID=secret),
        row(commit),
    )), {"github": provider})

    markdown = render_markdown(safe)
    json_report = render_json(safe)
    lab.require_safe_evidence(repr(safe), repr(asdict(safe[0])), json_report, markdown)
    assert not hasattr(safe[0], "secret")
    assert safe[0].file == safe[0].fingerprint == safe[0].console_url == safe[0].last_verified == ""
    assert safe[0].commit is None
    assert safe[0].rotation_steps == ("revoke the old credential",)
    assert safe[0].confidence == "high"
    assert safe[2].secret_masked == "****"


@pytest.mark.parametrize(
    ("value", "field", "group", "label"),
    [
        ("low", "confidence", None, "Confidence"),
        ("high", "confidence", None, "Confidence"),
        ("unknown", "provider", "by_provider", "Provider"),
        ("unknown", "rule_id", None, "Rule ID"),
        ("unremediated", "status", "by_status", "Status"),
    ],
    ids=["low-confidence", "high-confidence", "provider-fallback", "rule-fallback", "status"],
)
def test_generated_finding_labels_cannot_disclose_a_detected_value(
    value, field, group, label, lab
):
    token = lab.fake_token("AKIA", 16)
    provider = Provider(
        name="aws", rule_ids=[], prefixes=["AKIA"], console_url="", rotation_steps=[],
        live_check=None, last_verified="", source_urls=[],
    )
    safe = prepare_findings(parse_report(payload(
        row(value, RuleID=""), row(token),
    )), {"aws": provider})
    decoded = json.loads(render_json(safe))
    markdown = render_markdown(safe)

    def string_values(data):
        if isinstance(data, str):
            yield data
        elif isinstance(data, dict):
            for item in data.values():
                yield from string_values(item)
        elif isinstance(data, (list, tuple)):
            for item in data:
                yield from string_values(item)

    public_values = list(string_values([asdict(item) for item in safe]))
    decoded_values = list(string_values(decoded["findings"]))
    grouping_keys = list(decoded["summary"]["by_provider"]) + list(decoded["summary"]["by_status"])
    heading = f"- **{label}:** "
    markdown_values = [
        line.removeprefix(heading) for line in markdown.splitlines() if line.startswith(heading)
    ]
    markdown_headings = [
        line.split(": ", 1)[1] for line in markdown.splitlines()
        if line.startswith("## Finding ") and ": " in line
    ]
    for exported in (
        public_values, decoded_values, grouping_keys, markdown_values, markdown_headings,
    ):
        if any(value in item for item in exported):
            pytest.fail("a detected value reached the public report data", pytrace=False)
    expected_item = decoded["findings"][1 if value == "high" else 0]
    assert expected_item.get(field) is None
    if group:
        assert value not in decoded["summary"][group]
    assert decoded["summary"]["total"] == 2
