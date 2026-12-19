"""Tests for preflight tool checks (Task 2)."""

from unittest.mock import patch

import pytest

from gawblin import preflight
from gawblin.preflight import PreflightError, check_tools


def test_packaged_gitleaks_takes_precedence_over_path(monkeypatch, tmp_path):
    bundle = tmp_path / "_vendor" / "gitleaks.exe"
    bundle.parent.mkdir()
    bundle.touch()
    external = tmp_path / "external.exe"
    monkeypatch.setattr(preflight, "__file__", str(tmp_path / "preflight.py"))
    monkeypatch.setattr(preflight.shutil, "which", lambda _: str(external))
    assert preflight.select_gitleaks() == bundle.resolve()


def _make_run_mock(responses: dict[tuple[str, ...], object]) -> object:
    """Build a subprocess.run mock that returns different outputs per command."""

    def side_effect(cmd, **kwargs):
        key = tuple(cmd)
        if key in responses:
            return responses[key]
        return type("R", (), {"returncode": 1, "stdout": "", "stderr": ""})()

    return side_effect


_GIT_VERSION = type("R", (), {"returncode": 0, "stdout": "git version 2.55.0.windows.3"})()
_GITLEAKS_VERSION = type("R", (), {"returncode": 0, "stdout": "8.30.1"})()
_FILTER_REPO_VERSION = type("R", (), {"returncode": 0, "stdout": "a40bce548d2c"})()


@patch("gawblin.preflight.shutil.which")
@patch("gawblin.preflight.subprocess.run")
def test_check_tools_all_present(mock_run, mock_which):
    mock_which.side_effect = lambda tool: f"/usr/bin/{tool}"
    mock_run.side_effect = _make_run_mock({
        ("/usr/bin/git", "--version"): _GIT_VERSION,
        ("/usr/bin/gitleaks", "version"): _GITLEAKS_VERSION,
        ("/usr/bin/git", "filter-repo", "--version"): _FILTER_REPO_VERSION,
    })

    result = check_tools()
    assert result == {
        "git": "2.55.0.windows.3",
        "gitleaks": "8.30.1",
        "git-filter-repo": "a40bce548d2c",
    }


@patch("gawblin.preflight.shutil.which")
@patch("gawblin.preflight.subprocess.run")
def test_check_tools_missing_gitleaks(mock_run, mock_which):
    mock_which.side_effect = lambda tool: None if tool == "gitleaks" else f"/usr/bin/{tool}"
    mock_run.side_effect = _make_run_mock({
        ("/usr/bin/git", "--version"): _GIT_VERSION,
        ("/usr/bin/git", "filter-repo", "--version"): _FILTER_REPO_VERSION,
    })

    with pytest.raises(PreflightError, match="gitleaks"):
        check_tools()


@patch("gawblin.preflight.shutil.which")
@patch("gawblin.preflight.subprocess.run")
def test_check_tools_missing_git_filter_repo(mock_run, mock_which):
    mock_which.side_effect = lambda tool: None if tool == "git-filter-repo" else f"/usr/bin/{tool}"
    mock_run.side_effect = _make_run_mock({
        ("/usr/bin/git", "--version"): _GIT_VERSION,
        ("/usr/bin/gitleaks", "version"): _GITLEAKS_VERSION,
    })

    with pytest.raises(PreflightError, match="git-filter-repo"):
        check_tools()


@patch("gawblin.preflight.shutil.which")
@patch("gawblin.preflight.subprocess.run")
def test_check_tools_below_minimum_git(mock_run, mock_which):
    mock_which.side_effect = lambda tool: f"/usr/bin/{tool}"
    old_git = type("R", (), {"returncode": 0, "stdout": "git version 2.40.0"})()
    mock_run.side_effect = _make_run_mock({
        ("/usr/bin/git", "--version"): old_git,
        ("/usr/bin/gitleaks", "version"): _GITLEAKS_VERSION,
        ("/usr/bin/git", "filter-repo", "--version"): _FILTER_REPO_VERSION,
    })

    with pytest.raises(PreflightError, match="git"):
        check_tools()
