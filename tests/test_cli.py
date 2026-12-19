"""CLI scan entry point with an in-memory scanner double."""

import json

import pytest
from test_scan_boundary import payload, row

from gawblin.cli import main
from gawblin.preflight import PreflightError
from gawblin.scanner import ScannerError


@pytest.fixture
def never_scan(monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("the scanner was called for rejected CLI input", pytrace=False)

    monkeypatch.setattr("gawblin.cli.run_gitleaks", fail)


@pytest.mark.parametrize("flag,expected", [("--help", "scan"), ("--version", "gawblin")])
def test_help_and_version(flag, expected, capsys):
    with pytest.raises(SystemExit) as caught:
        main([flag])
    assert caught.value.code == 0
    assert expected in capsys.readouterr().out.lower()


def test_invalid_path_returns_operational_error(lab, capsys, never_scan):
    fake = lab.fake_token("path_", 12)
    assert main(["scan", str(lab.scratch / fake)]) == 2
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out, result.err)
    assert "scan directory not found" in result.err


def test_non_git_directory_returns_operational_error(tmp_path, capsys, monkeypatch, never_scan):
    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: False)
    assert main(["scan", str(tmp_path)]) == 2
    assert "not a git repository" in capsys.readouterr().err.lower()


@pytest.mark.parametrize("scan_error", [
    ScannerError("Gitleaks scan failed"), PreflightError("Gitleaks executable not found on PATH"),
])
def test_scan_failure_cannot_render_or_overwrite(scan_error, lab, capsys, monkeypatch):
    def fail(_):
        raise scan_error

    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: True)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", fail)
    report = lab.scratch / "existing.json"
    report.write_text("untouched\n", encoding="utf-8")
    assert main(["scan", str(lab.repo), "--output", str(report)]) == 2
    assert report.read_text(encoding="utf-8") == "untouched\n"
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err.startswith("Error: Gitleaks")


@pytest.mark.parametrize("fmt", ["json", "markdown"])
@pytest.mark.parametrize("output_file", [False, True])
def test_pipeline_renders_only_sanitized_fields(fmt, output_file, lab, capsys, monkeypatch):
    secret = lab.fake_token("AKIA", 16)
    data = payload(row(secret, File="path\n<b>unexpected block"))
    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: True)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda _: data)
    report = lab.scratch / "scan-output"
    cmd = ["scan", str(lab.repo), "--format", fmt]
    if output_file:
        cmd.extend(["--output", str(report)])
    assert main(cmd) == 1
    result = capsys.readouterr()
    assert result.err == ""
    if output_file:
        assert result.out == ""
        output = report.read_text(encoding="utf-8")
    else:
        output = result.out
    lab.require_safe_evidence(output)
    assert "AKIA****" in output
    assert "unexpected block" not in output
    if fmt == "json":
        assert json.loads(output)["summary"]["total"] == 1
    else:
        assert "Confidence — ` high `" in output


@pytest.mark.parametrize("rows", ["empty", "suppressed"])
def test_no_reportable_findings_return_clean(rows, lab, capsys, monkeypatch):
    fake = lab.fake_token("pk_test_", 16)
    data = payload() if rows == "empty" else payload(row(fake))
    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: True)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda _: data)
    assert main(["scan", str(lab.repo), "--format", "json"]) == 0
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out, result.err)
    rendered = json.loads(result.out)
    assert rendered["findings"] == []
    assert "history_rewrite" not in rendered


def test_unwritable_report_has_fixed_diagnostic(lab, capsys, monkeypatch):
    fake = lab.fake_token("path_", 12)
    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: True)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda _: b"[]")
    assert main(["scan", str(lab.repo), "--output", str(lab.scratch / fake / "scan.json")]) == 2
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out, result.err)
    assert result.err == "Error: scan report could not be written\n"


def test_parser_accepts_rewrite_and_restore():
    from gawblin.cli import build_parser

    parser = build_parser()
    rewrite = parser.parse_args(["rewrite", "repo", "--dry-run"])
    assert (rewrite.path, rewrite.dry_run) == ("repo", True)
    restore = parser.parse_args(["restore", "backup", "destination"])
    assert (restore.backup, restore.destination) == ("backup", "destination")


def test_scan_history_requires_terminal_and_preserves_json_report(lab, capsys, monkeypatch):
    detected = lab.fake_token("ghp_", 36)
    monkeypatch.setattr("gawblin.cli.snapshot_history", lambda _: None)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda _: payload(row(detected)))
    monkeypatch.setattr("gawblin.cli._has_live_terminal", lambda: False)

    def unexpected(*args, **kwargs):
        pytest.fail("rewrite was called without terminal consent", pytrace=False)

    monkeypatch.setattr("gawblin.cli.rewrite_history", unexpected)
    assert main(["scan", str(lab.repo), "--format", "json", "--rewrite-history"]) == 2
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out, result.err)
    assert "interactive terminal" in result.err
    assert json.loads(result.out)["findings"][0]["activity"]["state"] == "unknown"


@pytest.mark.parametrize("fmt", ["json", "markdown"])
@pytest.mark.parametrize(
    "scenario", ["rewritten", "failed", "preflight", "collision", "json-fragment-collision"],
)
def test_scan_report_history_outcome(lab, capsys, monkeypatch, fmt, scenario):
    from gawblin.history import HistoryError, RewriteError

    collision = {
        "collision": "rewritten",
        "json-fragment-collision": '"history_rewrite": "rewritten"',
    }.get(scenario)
    detected = lab.fake_token(collision, 0) if collision else lab.fake_token("ghp_", 36)
    backup = lab.scratch / "protected-mirror"

    def snapshot(_):
        if scenario == "preflight":
            raise HistoryError("Working tree must be clean")

    def rewrite_history(*args, **kwargs):
        if scenario == "preflight":
            pytest.fail("rewrite started after failed repository preflight", pytrace=False)
        if scenario == "failed":
            raise RewriteError("test-only rewrite diagnostic", backup)
        return backup

    monkeypatch.setattr("gawblin.cli._is_git_directory", lambda _: True)
    monkeypatch.setattr("gawblin.cli.snapshot_history", snapshot)
    monkeypatch.setattr("gawblin.cli.run_gitleaks", lambda _: payload(row(detected)))
    monkeypatch.setattr("gawblin.cli._has_live_terminal", lambda: True)
    monkeypatch.setattr("gawblin.cli.rewrite_history", rewrite_history)
    expected_exit = 2 if scenario in {"failed", "preflight"} else 1
    assert main(["scan", str(lab.repo), "--format", fmt, "--rewrite-history"]) == expected_exit
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out)
    assert str(backup) not in result.out
    assert "test-only rewrite diagnostic" not in result.out
    status = "failed" if expected_exit == 2 else "rewritten"
    if fmt == "json":
        report = json.loads(result.out)
        assert report["findings"][0]["activity"]["state"] == "unknown"
        assert report.get("history_rewrite") == (None if collision else status)
    else:
        assert "Unknown" in result.out
        if collision:
            assert "History rewrite —" not in result.out
        else:
            assert f"History rewrite — {status}" in result.out


@pytest.mark.integration
def test_history_dry_run_scans_and_writes_no_backup(lab, git_repo, require_tool, capsys):
    require_tool("gitleaks")
    detected = lab.fake_token("ghp_", 36)
    (lab.repo / "demo.py").write_text(f'token = "{detected}"\n', encoding="ascii")
    git_repo("add", "demo.py")
    git_repo("commit", "-m", "Add test credential")
    head = git_repo("rev-parse", "HEAD")
    assert main(["rewrite", str(lab.repo), "--dry-run"]) == 0
    result = capsys.readouterr()
    lab.require_safe_evidence(result.out, result.err)
    assert "History preview covers 1 finding(s)" in result.out
    assert "ghp_****" in result.out
    assert git_repo("rev-parse", "HEAD") == head
    assert not list(lab.root.glob("repo.mirror-backup-*"))
