"""Win32 Job Object and synchronous pipe cancellation primitives."""

import ctypes
from ctypes import wintypes
from subprocess import Popen

_JOB_ACCOUNTING = 1
_JOB_EXTENDED_LIMITS = 9
_JOB_KILL_ON_CLOSE = 0x00002000
_THREAD_TERMINATE = 0x0001
_ERROR_NOT_FOUND = 1168


class _BasicLimits(ctypes.Structure):
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    )


class _IoCounters(ctypes.Structure):
    _fields_ = (
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    )


class _ExtendedLimits(ctypes.Structure):
    _fields_ = (
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


class _BasicAccounting(ctypes.Structure):
    _fields_ = (
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD),
    )


# Only the Windows worker imports this module at runtime.
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]


def _bind(name, result, *arguments):
    function = getattr(_kernel, name)
    function.restype = result
    function.argtypes = arguments
    return function


_create_job = _bind(
    "CreateJobObjectW", wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCWSTR
)
_set_job = _bind(
    "SetInformationJobObject",
    wintypes.BOOL,
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.DWORD,
)
_assign_job = _bind(
    "AssignProcessToJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE
)
_is_in_job = _bind(
    "IsProcessInJob", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE, wintypes.LPBOOL
)
_terminate_job = _bind(
    "TerminateJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT
)
_query_job = _bind(
    "QueryInformationJobObject",
    wintypes.BOOL,
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.LPDWORD,
)
_close = _bind("CloseHandle", wintypes.BOOL, wintypes.HANDLE)
_open_thread = _bind(
    "OpenThread", wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD
)
_cancel_io = _bind("CancelSynchronousIo", wintypes.BOOL, wintypes.HANDLE)


def _check(result):
    if not result:
        raise OSError(ctypes.get_last_error())


class Job:
    def __init__(self) -> None:
        # A NULL security descriptor creates a noninheritable handle.
        self._handle = _create_job(None, None)
        _check(self._handle)
        configured = False
        try:
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _JOB_KILL_ON_CLOSE
            _check(
                _set_job(
                    self._handle,
                    _JOB_EXTENDED_LIMITS,
                    ctypes.byref(limits),
                    ctypes.sizeof(limits),
                )
            )
            configured = True
        finally:
            if not configured:
                self.close()

    def assign(self, process: Popen[bytes]) -> None:
        # CPython's original process handle stays valid until the supervisor
        # has finished waiting. Reopening through a numeric PID isn't needed.
        process_handle = int(process._handle)  # type: ignore[attr-defined]
        _check(_assign_job(self._handle, process_handle))
        member = wintypes.BOOL()
        _check(_is_in_job(process_handle, self._handle, ctypes.byref(member)))
        if not member.value:
            raise OSError("worker job membership was not verified")

    def terminate(self) -> None:
        _check(_terminate_job(self._handle, 1))

    def active_processes(self) -> int:
        accounting = _BasicAccounting()
        _check(
            _query_job(
                self._handle,
                _JOB_ACCOUNTING,
                ctypes.byref(accounting),
                ctypes.sizeof(accounting),
                None,
            )
        )
        return accounting.ActiveProcesses

    def close(self) -> None:
        if self._handle is not None:
            _check(_close(self._handle))
            self._handle = None


def open_thread(native_id: int) -> int:
    handle = _open_thread(_THREAD_TERMINATE, False, native_id)
    _check(handle)
    return handle


def cancel_io(handle: int) -> None:
    if not _cancel_io(handle):
        error = ctypes.get_last_error()  # type: ignore[attr-defined]
        if error != _ERROR_NOT_FOUND:
            raise OSError(error)


def close_thread(handle: int) -> None:
    _check(_close(handle))


def close_process(process: Popen[bytes]) -> None:
    # Close the original CPython Windows process handle after waiting.
    process._handle.Close()  # type: ignore[attr-defined]
