"""Bounded binary transport for application-owned worker entry points.

The entry point must read one byte from binary stdin and exit unless it equals
START_FRAME. Keep operation imports, input processing, and child launches below
that gate. The remainder of stdin is the request, terminated by EOF.
"""

import math
import os
import queue
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

if os.name == "nt":
    from . import _win_job


START_FRAME = b"\x01"
_CHUNK_SIZE = 64 * 1024
_POLL_INTERVAL = 0.01
_CLEANUP_TIMEOUT = 2.0
_PipeResult = tuple[str | None, bytes | None]

_REASONS = {
    "limits": "invalid worker limits",
    "launch": "worker could not start",
    "containment": "worker containment could not be established",
    "timeout": "worker deadline exceeded",
    "output_limit": "worker output limit exceeded",
    "io": "worker transport failed",
    "cleanup": "worker cleanup could not be verified",
}


class WorkerError(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(_REASONS[reason])
        self.reason = reason


@dataclass(frozen=True)
class WorkerResult:
    returncode: int
    stdout: bytes


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


class _PipeTask(threading.Thread):
    def __init__(
        self,
        stream: BinaryIO,
        transfer: Callable[[BinaryIO, Callable[[], None]], bytes | None],
        ready: queue.Queue[_PipeResult],
        stop: threading.Event,
        deadline: float,
    ) -> None:
        super().__init__(name="gawblin-worker-pipe", daemon=True)
        self.stream = stream
        self.transfer = transfer
        self.ready = ready
        self.stop = stop
        self.deadline = deadline
        self._lock = threading.Lock()
        self._native_handle: int | None = None

    def _check_deadline(self) -> None:
        if self.stop.is_set() or not _remaining(self.deadline):
            raise WorkerError("timeout")

    def run(self) -> None:
        reason = None
        output = None
        try:
            if os.name == "nt":
                with self._lock:
                    self._native_handle = _win_job.open_thread(
                        threading.get_native_id()
                    )
            else:
                os.set_blocking(self.stream.fileno(), False)
            output = self.transfer(self.stream, self._check_deadline)
        except WorkerError as error:
            reason = error.reason
        except Exception:  # noqa: BLE001 - never emit a thread traceback with transport data
            reason = "io"
        finally:
            try:
                self.stream.close()
            except OSError:
                reason = "cleanup"
            with self._lock:
                if self._native_handle is not None:
                    try:
                        _win_job.close_thread(self._native_handle)
                    except OSError:
                        reason = "cleanup"
                    finally:
                        self._native_handle = None
            self.ready.put_nowait((reason, output if reason is None else None))

    def cancel(self) -> None:
        with self._lock:
            if self._native_handle is not None:
                _win_job.cancel_io(self._native_handle)


def _read_output(stream: BinaryIO, check: Callable[[], None], cap: int) -> bytes:
    output = bytearray()
    while True:
        check()
        chunk = stream.read(min(_CHUNK_SIZE, cap - len(output) + 1))
        if chunk is None:
            time.sleep(_POLL_INTERVAL)
            continue
        if not chunk:
            return bytes(output)
        if len(chunk) > cap - len(output):
            raise WorkerError("output_limit")
        output.extend(chunk)


def _write_request(stream: BinaryIO, check: Callable[[], None], payload: bytes) -> None:
    for part in (memoryview(START_FRAME), memoryview(payload)):
        while part:
            check()
            count = stream.write(part[:_CHUNK_SIZE])
            if count is None:
                time.sleep(_POLL_INTERVAL)
                continue
            if count <= 0:
                raise WorkerError("io")
            part = part[count:]


def _wait_for_worker(process: subprocess.Popen[bytes], deadline: float) -> None:
    if sys.platform == "win32":
        process.wait(timeout=_remaining(deadline))
    elif sys.platform != "darwin" and hasattr(os, "waitid"):
        # Keep the leader's PID pinned until cleanup signals its process group.
        flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
        while os.waitid(os.P_PID, process.pid, flags) is None:
            remaining = _remaining(deadline)
            if not remaining:
                raise WorkerError("timeout")
            time.sleep(min(_POLL_INTERVAL, remaining))
    else:
        raise WorkerError("containment")


def _stop_pipes(tasks: Sequence[_PipeTask], deadline: float) -> bool:
    closed = True
    for task in tasks:
        if task.ident is None:
            try:
                task.stream.close()
            except OSError:
                closed = False
    running = [task for task in tasks if task.is_alive()]
    while running and _remaining(deadline):
        for task in running:
            try:
                task.cancel()
            except OSError:
                # Successful thread exit verifies that the operation settled.
                pass
            task.join(min(_POLL_INTERVAL, _remaining(deadline)))
        running = [task for task in running if task.is_alive()]
    return closed and not running


def _drain_posix_stdout(fd: int, deadline: float) -> bool:
    # The independent read descriptor stays open when the transport reader
    # stops. EOF proves the inherited writers have released the pipe.
    os.set_blocking(fd, False)
    while remaining := _remaining(deadline):
        try:
            if not os.read(fd, _CHUNK_SIZE):
                return True
        except BlockingIOError:
            time.sleep(min(_POLL_INTERVAL, remaining))
    return False


def _darwin_group_exited(leader: int, timeout: float) -> bool:
    """Verify a pinned macOS group contains only exited zombie processes."""
    try:
        result = subprocess.run(
            ["/bin/ps", "-axo", "pid=,pgid=,stat="], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False,
        )
        if result.returncode or len(result.stdout) > 4 * 1024 * 1024:
            return False
        members = []
        for row in result.stdout.splitlines():
            pid, group, state = row.split()
            if int(group) == leader:
                members.append((int(pid), state.startswith(b"Z")))
        return bool(members) and (leader, True) in members and all(exited for _, exited in members)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _cleanup(
    process: subprocess.Popen[bytes] | None,
    job: "_win_job.Job | None",
    assigned: bool,
    tasks: Sequence[_PipeTask],
    stop: threading.Event,
    ready: queue.Queue[_PipeResult],
    cleanup_stdout: int | None,
) -> bool:
    deadline = time.monotonic() + _CLEANUP_TIMEOUT
    stop.set()
    clean = True
    if job is not None:
        try:
            job.terminate()
        except OSError:
            clean = False
            # Kill-on-close is the fallback when explicit termination fails.
            try:
                job.close()
                job = None
            except OSError:
                pass

    if process is not None:
        try:
            if sys.platform != "win32" and os.name == "posix" and assigned:
                os.killpg(process.pid, signal.SIGKILL)
            elif not assigned or not clean:
                process.kill()
        except ProcessLookupError:
            pass
        except PermissionError:
            # Darwin can reject signaling a group whose leader is already a
            # zombie. Keep the PID pinned and independently verify every member.
            if not (sys.platform == "darwin" and assigned
                    and _darwin_group_exited(process.pid, _remaining(deadline))):
                clean = False
        except OSError:
            clean = False

        if not tasks:
            for stream in (process.stdin, process.stdout):
                try:
                    # Both streams were created with subprocess.PIPE.
                    cast(BinaryIO, stream).close()
                except OSError:
                    clean = False

        if not _stop_pipes(tasks, deadline):
            clean = False
        if cleanup_stdout is not None:
            try:
                if not _drain_posix_stdout(cleanup_stdout, deadline):
                    clean = False
            except OSError:
                clean = False
            finally:
                try:
                    os.close(cleanup_stdout)
                except OSError:
                    clean = False
        try:
            process.wait(timeout=_remaining(deadline))
        except (OSError, subprocess.TimeoutExpired):
            clean = False
        finally:
            if os.name == "nt":
                try:
                    _win_job.close_process(process)
                except OSError:
                    clean = False

    if job is not None:
        try:
            while job.active_processes():
                remaining = _remaining(deadline)
                if not remaining:
                    clean = False
                    break
                time.sleep(min(_POLL_INTERVAL, remaining))
        except OSError:
            clean = False
        finally:
            try:
                job.close()
            except OSError:
                clean = False

    # A thread can detect a handle-close failure after the main exchange fails.
    while not ready.empty():
        reason, _ = ready.get_nowait()
        if reason == "cleanup":
            clean = False
    return clean


def run_worker(
    argv: Sequence[str], payload: bytes, *, cwd: Path, timeout: float, max_output: int
) -> WorkerResult:
    """Run a gated entry point and collect one complete bounded response."""
    if not math.isfinite(timeout) or timeout <= 0 or max_output < 0:
        raise WorkerError("limits")

    deadline = time.monotonic() + timeout
    process = None
    job = None
    assigned = False
    cleanup_stdout = None
    exit_queue = None
    tasks: tuple[_PipeTask, ...] = ()
    ready: queue.Queue[_PipeResult] = queue.Queue()
    stop = threading.Event()
    output = b""
    phase = "containment"
    try:
        if os.name == "nt":
            job = _win_job.Job()
        elif sys.platform == "darwin":
            exit_queue = select.kqueue()
        elif not hasattr(os, "waitid"):
            raise WorkerError("containment")
        phase = "launch"
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            shell=False,
            close_fds=True,
            bufsize=0,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=os.name == "posix",
        )
        phase = "containment"
        if job is not None:
            job.assign(process)
        elif sys.platform != "win32" and os.getpgid(process.pid) != process.pid:
            raise WorkerError("containment")
        assigned = True
        if sys.platform == "darwin" and exit_queue is not None:
            # Register while the child is still gated so a quick exit is observed.
            event = select.kevent(
                process.pid, filter=select.KQ_FILTER_PROC, fflags=select.KQ_NOTE_EXIT
            )
            exit_queue.control([event], 0, 0)
        if not _remaining(deadline):
            raise WorkerError("timeout")

        phase = "io"
        # subprocess.PIPE with binary mode provides both streams.
        stdout = cast(BinaryIO, process.stdout)
        stdin = cast(BinaryIO, process.stdin)
        if os.name == "posix":
            cleanup_stdout = os.dup(stdout.fileno())
        tasks = (
            _PipeTask(
                stdout,
                lambda pipe, check: _read_output(pipe, check, max_output),
                ready,
                stop,
                deadline,
            ),
            _PipeTask(
                stdin,
                lambda pipe, check: _write_request(pipe, check, payload),
                ready,
                stop,
                deadline,
            ),
        )
        for task in tasks:
            task.start()
        for _ in tasks:
            pipe_reason, pipe_output = ready.get(timeout=_remaining(deadline))
            if pipe_reason is not None:
                raise WorkerError(pipe_reason)
            if pipe_output is not None:
                output = pipe_output
        if sys.platform == "darwin" and exit_queue is not None:
            # Observe exit without reaping the process group leader.
            events = exit_queue.control(None, 1, _remaining(deadline))
            if not events:
                raise WorkerError("timeout")
            event = events[0]
            if (
                event.ident != process.pid
                or event.filter != select.KQ_FILTER_PROC
                or event.flags & select.KQ_EV_ERROR
                or not event.fflags & select.KQ_NOTE_EXIT
            ):
                raise WorkerError("io")
        else:
            _wait_for_worker(process, deadline)
        if not _remaining(deadline):
            raise WorkerError("timeout")
        reason = None
    except WorkerError as error:
        reason = error.reason
    except (queue.Empty, subprocess.TimeoutExpired):
        reason = "timeout"
    except Exception:  # noqa: BLE001 - process exceptions can contain argv or request data
        reason = phase
    finally:
        try:
            if sys.platform == "darwin" and exit_queue is not None:
                exit_queue.close()
        except OSError:
            reason = "cleanup"
        finally:
            if not _cleanup(process, job, assigned, tasks, stop, ready, cleanup_stdout):
                reason = "cleanup"

    if reason is not None:
        raise WorkerError(reason) from None
    # Success requires a launched worker and a completed cleanup wait.
    returncode = cast(subprocess.Popen[bytes], process).returncode
    if os.name == "nt" and returncode >= 2**31:
        returncode -= 2**32
    return WorkerResult(returncode, output)
