"""Run Gitleaks through the bounded worker with a stdout-only JSON report."""

import sys
from collections.abc import Sequence
from pathlib import Path

from gawblin._worker import WorkerError, WorkerResult, run_worker
from gawblin.parser import MAX_REPORT_BYTES, ReportError, parse_report
from gawblin.preflight import select_gitleaks, verify_gitleaks

_WORKER = Path(__file__).with_name("_scanner_worker.py").resolve()
_FINDINGS_STATUS = 10
_SCAN_TIMEOUT = 120


class ScannerError(RuntimeError):
    """The scan ended without a complete validated report."""


def _invoke_tool(
    executable: Path, args: Sequence[str], *, cwd: Path, timeout: float, max_output: int
) -> WorkerResult:
    return run_worker(
        [sys.executable, "-I", "-B", str(_WORKER), str(executable), *args],
        b"", cwd=cwd, timeout=timeout, max_output=max_output,
    )


def _scan(executable: Path, repo: Path) -> WorkerResult:
    try:
        return _invoke_tool(
            executable,
            [
                "git", "--no-banner", "--no-color", "--log-level=fatal",
                "--report-format=json", "--report-path=-",
                f"--exit-code={_FINDINGS_STATUS}", f"--timeout={_SCAN_TIMEOUT}", "--", ".",
            ],
            cwd=repo, timeout=_SCAN_TIMEOUT, max_output=MAX_REPORT_BYTES,
        )
    except WorkerError as error:
        reason = str(error)
    raise ScannerError(f"Gitleaks scan failed: {reason}")


def _validate_report(result: WorkerResult) -> None:
    try:
        found = bool(parse_report(result.stdout))
        if found == (result.returncode == _FINDINGS_STATUS):
            return
    except ReportError:
        pass
    raise ScannerError("invalid Gitleaks report")


def run_gitleaks(repo_path: str) -> bytes:
    """Return validated report bytes for private processing."""
    repo = Path(repo_path).absolute()
    executable = select_gitleaks()
    verify_gitleaks(
        lambda: _invoke_tool(executable, ["version"], cwd=repo, timeout=10, max_output=128)
    )
    result = _scan(executable, repo)
    if result.returncode not in (0, _FINDINGS_STATUS):
        raise ScannerError("Gitleaks scan failed")
    _validate_report(result)
    return result.stdout
