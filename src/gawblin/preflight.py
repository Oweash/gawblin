"""Preflight checks for external tools."""

import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from gawblin._worker import WorkerError, WorkerResult

GITLEAKS_VERSION = "8.30.1"
_GIT_MINIMUM = (2, 55, 0)
_GIT_VERSION = re.compile(r"git version ((\d{1,8})\.(\d{1,8})\.(\d{1,8})(?:[.\w-]*)?)")
_FILTER_REPO_VERSION = re.compile(r"(?:[a-f0-9]{7,64}|\d{1,8}\.\d{1,8}\.\d{1,8})")


class PreflightError(RuntimeError):
    """A required tool could not be selected or verified."""


def _bundled_gitleaks() -> Path | None:
    candidate = Path(__file__).with_name("_vendor") / "gitleaks.exe"
    return candidate if candidate.is_file() else None


def select_gitleaks() -> Path:
    """Resolve the single executable the version probe and scan will use."""
    candidate = _bundled_gitleaks() or shutil.which("gitleaks")
    if candidate is None:
        raise PreflightError("Gitleaks executable not found on PATH")
    try:
        return Path(candidate).resolve()
    except (OSError, RuntimeError, ValueError):
        pass
    raise PreflightError("Gitleaks executable could not be resolved")


def verify_gitleaks(probe: Callable[[], WorkerResult]) -> None:
    """Accept only the version validated for the stdout report protocol."""
    try:
        result = probe()
    except WorkerError:
        pass
    else:
        if result.returncode == 0 and result.stdout.strip() == GITLEAKS_VERSION.encode("ascii"):
            return
    raise PreflightError(f"Gitleaks version {GITLEAKS_VERSION} is required")


def _read_version(argv: list[str], name: str) -> str:
    try:
        result = subprocess.run(
            argv, check=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="ascii", timeout=10,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    raise PreflightError(f"required tool '{name}' could not report its version")


def check_tools() -> dict[str, str]:
    """Verify versions for callers requiring the full set of tools."""
    git = _required_tool("git")
    match = _GIT_VERSION.fullmatch(_read_version([git, "--version"], "git"))
    if not match or tuple(map(int, match.groups()[1:])) < _GIT_MINIMUM:
        raise PreflightError("required tool 'git' version 2.55.0 or newer is required")

    gitleaks = str(_bundled_gitleaks() or _required_tool("gitleaks"))
    if _read_version([gitleaks, "version"], "gitleaks") != GITLEAKS_VERSION:
        raise PreflightError(f"Gitleaks version {GITLEAKS_VERSION} is required")

    _required_tool("git-filter-repo")
    filter_version = _read_version([git, "filter-repo", "--version"], "git-filter-repo")
    if not _FILTER_REPO_VERSION.fullmatch(filter_version):
        raise PreflightError("required tool 'git-filter-repo' returned an invalid version")
    return {"git": match[1], "gitleaks": GITLEAKS_VERSION, "git-filter-repo": filter_version}


def _required_tool(name: str) -> str:
    executable = shutil.which(name)
    if executable is None:
        raise PreflightError(f"required tool '{name}' not found on PATH")
    return executable
