"""Scanner command and pinned executable tests with a mocked transport."""

import subprocess
from unittest.mock import Mock

import pytest
from test_scan_boundary import payload, row

from gawblin import scanner
from gawblin._worker import WorkerResult
from gawblin.parser import MAX_REPORT_BYTES
from gawblin.preflight import PreflightError


@pytest.mark.parametrize("has_findings", [False, True])
def test_scan_uses_the_verified_executable_and_stdout(has_findings, monkeypatch, lab):
    executable = (lab.root / "one" / "gitleaks.exe").resolve()
    which = Mock(side_effect=[str(executable), "unexpected-switch"])
    monkeypatch.setattr("gawblin.preflight.shutil.which", which)
    key = lab.fake_token("unknown_", 12)
    data = payload(row(key)) if has_findings else b"[]"
    transport = Mock(
        side_effect=[WorkerResult(0, b"8.30.1\n"), WorkerResult(10 if has_findings else 0, data)]
    )
    monkeypatch.setattr(scanner, "run_worker", transport)

    if scanner.run_gitleaks(str(lab.repo)) != data:
        pytest.fail("scanner returned different report bytes", pytrace=False)
    assert which.call_count == 1
    version, scan = transport.call_args_list
    assert version.args[0][4:] == [str(executable), "version"]
    assert scan.args[0][4:] == [
        str(executable), "git", "--no-banner", "--no-color", "--log-level=fatal",
        "--report-format=json", "--report-path=-", "--exit-code=10", "--timeout=120", "--", ".",
    ]
    assert version.args[1] == scan.args[1] == b""
    assert scan.kwargs == {"cwd": lab.repo, "timeout": 120, "max_output": MAX_REPORT_BYTES}
    assert list(lab.repo.iterdir()) == []


@pytest.mark.parametrize("version", [b"8.30.0", b"8.30.2", b"8.30.1-dev", b"8.30.1\nextra"])
def test_unverified_version_prevents_scan(version, lab, monkeypatch):
    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(lab.root / "gitleaks.exe"))
    transport = Mock(return_value=WorkerResult(0, version))
    monkeypatch.setattr(scanner, "run_worker", transport)
    with pytest.raises(PreflightError, match="Gitleaks version 8.30.1 is required"):
        scanner.run_gitleaks(str(lab.repo))
    assert transport.call_count == 1


def test_probe_output_is_not_in_diagnostics(monkeypatch, lab):
    value = lab.fake_token("probe_", 12)
    monkeypatch.setattr("gawblin.preflight.shutil.which", lambda _: str(lab.root / "gitleaks.exe"))
    transport = Mock(return_value=WorkerResult(1, value.encode()))
    monkeypatch.setattr(scanner, "run_worker", transport)
    with pytest.raises(PreflightError) as caught:
        scanner.run_gitleaks(str(lab.repo))
    lab.require_safe_evidence(str(caught.value), repr(caught.value))
    assert caught.value.__context__ is None
    assert transport.call_count == 1


def test_worker_discards_stderr_and_checks_gate(monkeypatch):
    import io
    import sys

    from gawblin import _scanner_worker

    run = Mock(return_value=subprocess.CompletedProcess([], 10))
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["worker.py", "gitleaks.exe", "git"])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"\x00")))
    assert _scanner_worker.main() == 2
    run.assert_not_called()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"\x01")))
    assert _scanner_worker.main() == 10
    assert run.call_args.args == (["gitleaks.exe", "git"],)
    assert run.call_args.kwargs["stderr"] == subprocess.DEVNULL
    assert run.call_args.kwargs["stdout"] is sys.stdout.buffer
