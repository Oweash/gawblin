"""Keep Windows cleanup bound to verified filesystem handles."""

import ctypes
from contextlib import contextmanager
from ctypes import wintypes

_DELETE = 0x00010000
_WRITE_ATTRIBUTES = 0x00000100
_LIST_DIRECTORY = 0x00000001
_SHARE_READ_WRITE = 0x00000003
_OPEN_EXISTING = 3
_OPEN_DIRECTORY_OR_REPARSE_POINT = 0x02200000
_FILE_DISPOSITION_INFO_EX = 21
_DELETE_POSIX_IGNORE_READONLY = 0x00000013
_INVALID_HANDLE = wintypes.HANDLE(-1).value

_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_open_file = _kernel.CreateFileW
_open_file.argtypes = (
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
)
_open_file.restype = wintypes.HANDLE
_close_file = _kernel.CloseHandle
_close_file.argtypes = (wintypes.HANDLE,)
_close_file.restype = wintypes.BOOL
_set_file_info = _kernel.SetFileInformationByHandle
_set_file_info.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
_set_file_info.restype = wintypes.BOOL


@contextmanager
def protect(path, *, delete=False):
    # Other handles must not request delete access while this path is verified
    # and used. OPEN_REPARSE_POINT keeps the last path component unfollowed.
    handle = _open_file(
        str(path), (_DELETE | _WRITE_ATTRIBUTES) if delete else _LIST_DIRECTORY,
        _SHARE_READ_WRITE, None,
        _OPEN_EXISTING, _OPEN_DIRECTORY_OR_REPARSE_POINT, None,
    )
    if handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        if not _close_file(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def remove(handle):
    """Remove the opened object, including read-only Git objects."""
    flags = wintypes.DWORD(_DELETE_POSIX_IGNORE_READONLY)
    if not _set_file_info(handle, _FILE_DISPOSITION_INFO_EX, ctypes.byref(flags), ctypes.sizeof(flags)):
        raise ctypes.WinError(ctypes.get_last_error())
