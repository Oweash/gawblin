"""Exercise only inert, gated Python processes in the fixture-owned lab."""

import os
import subprocess
import sys
import threading
import time

import pytest

_CAP = 128 * 1024
_WORKER = """
import os
import subprocess
import sys
import time
from pathlib import Path

mode = sys.argv[1]
if mode == "gated":
    Path("ready").touch()
if sys.stdin.buffer.read(1) != b"\x01":
    sys.exit(98)
if mode == "gated":
    Path("authorized").touch()
if mode == "stalled":
    Path("stalled").touch()
    time.sleep(8)
if mode == "descendant":
    child = subprocess.Popen(
        [sys.executable, "-I", "-S", "-c", "import time; time.sleep(10)"],
        stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=subprocess.DEVNULL,
        close_fds=True,
    )
    pending = Path("pending-pid")
    pending.write_text(str(child.pid), encoding="ascii")
    pending.replace("descendant-pid")
    deadline = time.monotonic() + 8
    while not Path("descendant-observed").exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    sys.exit(0)
if mode == "descendant-posix":
    child = subprocess.Popen(
        [sys.executable, "-I", "-S", "-c", sys.argv[2]],
        stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=subprocess.DEVNULL,
        close_fds=True,
    )
    deadline = time.monotonic() + 5
    while not Path("descendant-ready").exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    sys.exit(0)
if mode == "concurrent":
    sys.stdout.buffer.write(b"x" * (128 * 1024))
    sys.stdout.buffer.flush()
    sys.exit(0 if len(sys.stdin.buffer.read()) == 1024 * 1024 else 97)
payload = sys.stdin.buffer.read()
if mode == "overflow":
    sys.stderr.buffer.write(payload[32:])
    sys.stderr.buffer.flush()
    sys.stdout.buffer.write(b"x" * (128 * 1024 + 1))
    sys.stdout.buffer.flush()
    time.sleep(8)
if mode == "exact":
    sys.stdout.buffer.write(b"x" * (128 * 1024))
if mode == "nonzero":
    sys.stdout.buffer.write(b"response")
    sys.exit(17)
if mode == "signed":
    sys.exit(-7)
"""
_POSIX_DESCENDANT = """
import fcntl
import time
from pathlib import Path

with open("descendant-lock", "wb") as marker:
    fcntl.flock(marker, fcntl.LOCK_EX)
    Path("descendant-ready").touch()
    deadline = time.monotonic() + 8
    while not Path("descendant-release").exists() and time.monotonic() < deadline:
        time.sleep(0.01)
"""


@pytest.fixture
def worker(lab):
    path = lab.scratch / "worker.py"
    path.write_text(_WORKER, encoding="ascii")

    def argv(mode, *arguments):
        return [sys.executable, "-I", "-S", "-B", str(path), mode, *arguments]

    return argv


@pytest.fixture
def boundary():
    from gawblin import _worker

    return _worker


def _threads():
    return set(threading.enumerate())


def _wait_for(path, timeout):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError
        time.sleep(0.01)


@pytest.mark.parametrize(
    ("mode", "cap", "returncode", "expected"),
    [
        ("exact", _CAP, 0, b"x" * _CAP),
        ("empty", 0, 0, b""),
        ("nonzero", len(b"response"), 17, b"response"),
        pytest.param(
            "signed",
            0,
            -7,
            b"",
            marks=pytest.mark.skipif(
                os.name != "nt", reason="native Windows signed status"
            ),
        ),
    ],
)
def test_complete_output_and_status(
    boundary, lab, worker, mode, cap, returncode, expected
):
    before = _threads()
    started = time.monotonic()
    result = boundary.run_worker(
        worker(mode), b"", cwd=lab.scratch, timeout=3, max_output=cap
    )
    assert result.returncode == returncode
    assert result.stdout == expected
    assert time.monotonic() - started < 4
    assert _threads() == before


def test_concurrent_input_and_output(boundary, lab, worker):
    started = time.monotonic()
    result = boundary.run_worker(
        worker("concurrent"),
        b"x" * (1024 * 1024),
        cwd=lab.scratch,
        timeout=3,
        max_output=_CAP,
    )
    assert result.returncode == 0
    assert result.stdout == b"x" * _CAP
    assert time.monotonic() - started < 4


def test_overflow_discards_diagnostics(boundary, lab, worker, capfd, caplog):
    payload = lab.fake_token("", 32)
    diagnostic = lab.fake_token("", 32)
    argument = lab.fake_token("test-argv-", 16)
    before = _threads()
    started = time.monotonic()
    with pytest.raises(boundary.WorkerError) as failure:
        boundary.run_worker(
            worker("overflow", argument),
            (payload + diagnostic).encode("ascii"),
            cwd=lab.scratch,
            timeout=4,
            max_output=_CAP,
        )
    assert time.monotonic() - started < 4
    assert _threads() == before
    captured = capfd.readouterr()
    lab.require_safe_evidence(
        str(failure.value),
        repr(failure.value),
        str(failure.value.__context__),
        str(failure.value.__cause__),
        captured.out,
        captured.err,
        caplog.text,
    )
    assert failure.value.reason == "output_limit"


def test_launch_error_discards_command(boundary, lab, capfd, caplog):
    argument = lab.fake_token("missing-executable-", 16)
    with pytest.raises(boundary.WorkerError) as failure:
        boundary.run_worker(
            [str(lab.scratch / argument)], b"", cwd=lab.scratch, timeout=2, max_output=0
        )
    captured = capfd.readouterr()
    lab.require_safe_evidence(
        str(failure.value),
        repr(failure.value),
        str(failure.value.__context__),
        str(failure.value.__cause__),
        captured.out,
        captured.err,
        caplog.text,
    )
    assert failure.value.reason == "launch"


def test_blocked_input_obeys_deadline(boundary, lab, worker):
    before = _threads()
    started = time.monotonic()
    with pytest.raises(boundary.WorkerError) as failure:
        boundary.run_worker(
            worker("stalled"),
            b"x" * (1024 * 1024),
            cwd=lab.scratch,
            timeout=1,
            max_output=0,
        )
    assert time.monotonic() - started < 4
    assert (lab.scratch / "stalled").is_file(), f"stalled marker absent; reason={failure.value.reason}; elapsed={time.monotonic() - started:.3f}"
    assert failure.value.reason == "timeout"
    assert _threads() == before


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS process exit queue")
@pytest.mark.parametrize("registration_fails", [False, True])
def test_darwin_exit_queue_closes(
    boundary, lab, worker, monkeypatch, registration_fails
):
    import select

    create_queue = select.kqueue
    queues = []

    class ExitQueue:
        def __init__(self):
            self.queue = create_queue()
            queues.append(self.queue)

        def control(self, changes, max_events, timeout):
            if changes is not None:
                _wait_for(lab.scratch / "ready", 2)
                assert not (lab.scratch / "authorized").exists()
                if registration_fails:
                    raise OSError("synthetic registration failure")
            return self.queue.control(changes, max_events, timeout)

        def close(self):
            self.queue.close()

    monkeypatch.setattr(select, "kqueue", ExitQueue)
    original_cleanup = boundary._cleanup

    def checked_cleanup(*args):
        process = args[0]
        original_killpg = os.killpg
        original_wait = process.wait

        def killpg(*values):
            try:
                return original_killpg(*values)
            except ProcessLookupError:
                raise
            except OSError as error:
                raise AssertionError(f"process group cleanup errno {error.errno}") from None

        def wait(*values, **keywords):
            try:
                return original_wait(*values, **keywords)
            except OSError as error:
                raise AssertionError(f"worker wait errno {error.errno}") from None

        monkeypatch.setattr(os, "killpg", killpg)
        monkeypatch.setattr(process, "wait", wait)
        original_stop = boundary._stop_pipes
        original_drain = boundary._drain_posix_stdout

        def stop(*values):
            result = original_stop(*values)
            assert result, "native cleanup did not stop transport threads"
            return result

        def drain(*values):
            result = original_drain(*values)
            assert result, "native cleanup did not observe stdout EOF"
            return result

        monkeypatch.setattr(boundary, "_stop_pipes", stop)
        monkeypatch.setattr(boundary, "_drain_posix_stdout", drain)
        return original_cleanup(*args)

    monkeypatch.setattr(boundary, "_cleanup", checked_cleanup)
    arguments = {"cwd": lab.scratch, "timeout": 4, "max_output": 0}
    if registration_fails:
        with pytest.raises(boundary.WorkerError) as failure:
            boundary.run_worker(worker("gated"), b"", **arguments)
        assert failure.value.reason == "containment"
        assert not (lab.scratch / "authorized").exists()
    else:
        assert boundary.run_worker(worker("gated"), b"", **arguments).returncode == 0
        assert (lab.scratch / "authorized").exists()
    assert len(queues) == 1 and queues[0].closed


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object assignment")
def test_assignment_failure_prevents_authorization(boundary, lab, worker, monkeypatch):
    import _winapi

    from gawblin import _win_job

    handles = []

    def deny_assignment(self, process):
        handles.append(_winapi.OpenProcess(0x00100000, False, process.pid))
        _wait_for(lab.scratch / "ready", 3)
        raise OSError("synthetic assignment failure")

    monkeypatch.setattr(_win_job.Job, "assign", deny_assignment)
    before = _threads()
    started = time.monotonic()
    try:
        with pytest.raises(boundary.WorkerError) as failure:
            boundary.run_worker(
                worker("gated"),
                b"fixture payload",
                cwd=lab.scratch,
                timeout=4,
                max_output=0,
            )
        assert time.monotonic() - started < 4
        assert len(handles) == 1
        assert _winapi.WaitForSingleObject(handles[0], 0) == _winapi.WAIT_OBJECT_0
        assert (lab.scratch / "ready").is_file()
        assert not (lab.scratch / "authorized").exists()
        assert failure.value.reason == "containment"
        assert _threads() == before
    finally:
        for handle in handles:
            _winapi.CloseHandle(handle)


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object allocation")
def test_job_setup_error_closes_acquired_handle(boundary, lab, worker, monkeypatch):
    from gawblin import _win_job

    create_job = _win_job._create_job
    close_handle = _win_job._close
    acquired = []
    open_handles = set()

    def record_open(*args):
        handle = create_job(*args)
        if handle:
            acquired.append(handle)
            open_handles.add(handle)
        return handle

    def record_close(handle):
        closed = close_handle(handle)
        if closed:
            open_handles.discard(handle)
        return closed

    def allocation_failure():
        raise MemoryError("synthetic job limits allocation failure")

    monkeypatch.setattr(_win_job, "_create_job", record_open)
    monkeypatch.setattr(_win_job, "_close", record_close)
    monkeypatch.setattr(_win_job, "_ExtendedLimits", allocation_failure)
    try:
        with pytest.raises(boundary.WorkerError) as failure:
            boundary.run_worker(
                worker("gated"), b"", cwd=lab.scratch, timeout=2, max_output=0
            )
        assert failure.value.reason == "containment"
        assert len(acquired) == 1
        assert not open_handles
        assert not (lab.scratch / "ready").exists()
    finally:
        for handle in open_handles:
            assert close_handle(handle)


@pytest.mark.skipif(
    os.name != "nt", reason="verifies exit with retained Windows handles"
)
def test_stdout_inheritor_dies_after_worker_exits(boundary, lab, worker, monkeypatch):
    import _winapi

    from gawblin import _win_job

    start_process = subprocess.Popen
    terminate_job = _win_job.Job.terminate
    processes = []
    parent_observed = threading.Event()
    descendant_handles = []
    observer_errors = []

    def record_worker(*args, **kwargs):
        process = start_process(*args, **kwargs)
        processes.append(process)
        return process

    def observe():
        try:
            pid_file = lab.scratch / "descendant-pid"
            _wait_for(pid_file, 5)
            pid = int(pid_file.read_text(encoding="ascii"))
            handle = _winapi.OpenProcess(0x00100001, False, pid)
            descendant_handles.append(handle)
            # Retain both handles before releasing the parent to exit. Opening
            # by PID after the release races the supervisor's handle cleanup.
            parent = _winapi.OpenProcess(0x00100000, False, processes[0].pid)
            try:
                (lab.scratch / "descendant-observed").touch()
                if (
                    _winapi.WaitForSingleObject(parent, 1000) == _winapi.WAIT_OBJECT_0
                    and _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
                ):
                    parent_observed.set()
            finally:
                _winapi.CloseHandle(parent)
        except (OSError, TimeoutError) as error:
            observer_errors.append(type(error).__name__)

    def terminate_after_observation(job):
        # The observer must inspect the live descendant before cleanup kills
        # it. This bounded rendezvous uses the existing cleanup deadline;
        # cleanup still runs even if the observation cannot complete.
        observer.join(0.5)
        return terminate_job(job)

    monkeypatch.setattr(subprocess, "Popen", record_worker)
    monkeypatch.setattr(_win_job.Job, "terminate", terminate_after_observation)
    before = _threads()
    observer = threading.Thread(target=observe, daemon=True)
    started = time.monotonic()
    observer.start()
    try:
        with pytest.raises(boundary.WorkerError) as failure:
            boundary.run_worker(
                worker("descendant"), b"", cwd=lab.scratch, timeout=2.5, max_output=0
            )
        assert time.monotonic() - started < 5
        observer.join(0.5)
        assert not observer_errors
        assert parent_observed.is_set()
        assert len(descendant_handles) == 1
        assert failure.value.reason == "timeout"
        assert (
            _winapi.WaitForSingleObject(descendant_handles[0], 1000)
            == _winapi.WAIT_OBJECT_0
        )
        assert _threads() == before
    finally:
        observer.join(6)
        for handle in descendant_handles:
            try:
                if _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT:
                    try:
                        _winapi.TerminateProcess(handle, 1)
                    except PermissionError:
                        # Termination may already be pending.
                        pass
                    assert (
                        _winapi.WaitForSingleObject(handle, 3000)
                        == _winapi.WAIT_OBJECT_0
                    )
            finally:
                _winapi.CloseHandle(handle)


@pytest.mark.skipif(os.name != "posix", reason="POSIX process group and advisory lock")
def test_posix_stdout_inheritor_releases_its_lock(boundary, lab, worker, monkeypatch):
    import fcntl

    kill_group = os.killpg
    signal_delivery_started = threading.Event()
    signals = []

    def delayed_kill(group, sig):
        def deliver():
            signal_delivery_started.set()
            kill_group(group, sig)

        timer = threading.Timer(0.2, deliver)
        signals.append(timer)
        timer.start()

    monkeypatch.setattr(os, "killpg", delayed_kill)
    before = _threads()
    started = time.monotonic()
    try:
        with pytest.raises(boundary.WorkerError) as failure:
            boundary.run_worker(
                worker("descendant-posix", _POSIX_DESCENDANT),
                b"",
                cwd=lab.scratch,
                timeout=2.5,
                max_output=0,
            )
        assert failure.value.reason == "timeout"
        assert (lab.scratch / "descendant-ready").exists()
        assert signal_delivery_started.is_set()
        signals[0].join(0.5)
        with (lab.scratch / "descendant-lock").open("rb") as marker:
            lock_deadline = time.monotonic() + 0.5
            while True:
                try:
                    fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= lock_deadline:
                        raise
                    time.sleep(0.01)
        assert time.monotonic() - started < 5
        assert _threads() == before
    finally:
        (lab.scratch / "descendant-release").touch()
        for timer in signals:
            timer.join(1)


@pytest.mark.skipif(os.name != "nt", reason="native Windows process handle count")
def test_repeated_workers_release_native_handles(boundary, lab, worker):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.argtypes = ()
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessHandleCount.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    kernel.GetProcessHandleCount.restype = wintypes.BOOL

    def handle_count():
        count = wintypes.DWORD()
        assert kernel.GetProcessHandleCount(
            kernel.GetCurrentProcess(), ctypes.byref(count)
        )
        return count.value

    arguments = {"cwd": lab.scratch, "timeout": 3, "max_output": 0}
    boundary.run_worker(worker("empty"), b"", **arguments)
    before = _threads()
    handles = handle_count()
    for _ in range(8):
        assert boundary.run_worker(worker("empty"), b"", **arguments).returncode == 0
    assert _threads() == before
    assert handle_count() == handles
