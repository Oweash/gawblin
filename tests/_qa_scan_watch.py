"""Observe Windows lab file changes, including files deleted before scan exit."""

import ctypes
import stat
import struct
from contextlib import contextmanager
from ctypes import wintypes

import pytest

_KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
_CHANGE_FILTER = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x100
_STOP = ".qa-scan-watch-stop"
_GIT_OBJECTS = r"repo\.git\objects"
_FILE_ACTION_MODIFIED = 3
_BUFFER_SIZE = 32 * 1024
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


def _api(name, result, *types):
    function = getattr(_KERNEL, name)
    function.restype = result
    function.argtypes = types
    return function


_DWORD = wintypes.DWORD
_HANDLE = wintypes.HANDLE
_BOOL = wintypes.BOOL
_POVERLAPPED = ctypes.POINTER(_Overlapped)
_OPEN = _api("CreateFileW", _HANDLE, wintypes.LPCWSTR, _DWORD, _DWORD, ctypes.c_void_p,
             _DWORD, _DWORD, _HANDLE)
_EVENT = _api("CreateEventW", _HANDLE, ctypes.c_void_p, _BOOL, _BOOL, wintypes.LPCWSTR)
_CLOSE = _api("CloseHandle", _BOOL, _HANDLE)
_READ = _api("ReadDirectoryChangesW", _BOOL, _HANDLE, ctypes.c_void_p, _DWORD, _BOOL,
             _DWORD, ctypes.POINTER(_DWORD), _POVERLAPPED, ctypes.c_void_p)
_RESULT = _api("GetOverlappedResultEx", _BOOL, _HANDLE, _POVERLAPPED, ctypes.POINTER(_DWORD),
               _DWORD, _BOOL)
_CANCEL = _api("CancelIoEx", _BOOL, _HANDLE, _POVERLAPPED)
_RESET = _api("ResetEvent", _BOOL, _HANDLE)


def _directory_signature(path):
    try:
        info = path.lstat()
    except OSError:
        return None
    if (not stat.S_ISDIR(info.st_mode) or not info.st_ino
            or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return None
    return (info.st_dev, info.st_ino, info.st_mode, info.st_file_attributes,
            info.st_mtime_ns, info.st_ctime_ns, info.st_atime_ns, info.st_size)


@contextmanager
def watch_writes(root):
    """Assert zero changes before a synthetic stop marker is removed."""
    directory = _OPEN(str(root), 1, 7, None, 3, 0x42000000, None)
    if directory in (None, _INVALID_HANDLE):
        pytest.fail("could not open the owned lab for file activity observation", pytrace=False)
    event = _EVENT(None, True, False, None)
    if not event:
        _CLOSE(directory)
        pytest.fail("could not create a directory observation event", pytrace=False)

    buffer = ctypes.create_string_buffer(_BUFFER_SIZE)
    operation = _Overlapped(hEvent=event)

    def arm():
        _RESET(event)
        if not _READ(directory, buffer, len(buffer), True, _CHANGE_FILTER, None,
                     ctypes.byref(operation), None):
            pytest.fail("could not arm the lab file watcher", pytrace=False)

    try:
        arm()
        object_dir = root / _GIT_OBJECTS
        before_object_dir = _directory_signature(object_dir)
        yield
        objects_unchanged = (
            before_object_dir is not None and before_object_dir == _directory_signature(object_dir)
        )
        marker = root / _STOP
        with marker.open("xb") as stream:
            stream.write(b"watcher control\n")
        marker.unlink()

        file_events = 0
        control_actions = set()
        for _ in range(8):
            count = _DWORD()
            if not _RESULT(directory, ctypes.byref(operation), ctypes.byref(count), 2000, False):
                pytest.fail("lab file activity observation did not complete", pytrace=False)
            if not count.value:
                pytest.fail("lab file activity observation overflowed", pytrace=False)

            offset = 0
            while True:
                skip, action, size = struct.unpack_from("<III", buffer, offset)
                start = offset + 12
                name = buffer[start:start + size].decode("utf-16-le")
                if name == _STOP:
                    control_actions.add(action)
                elif not (name == _GIT_OBJECTS and action == _FILE_ACTION_MODIFIED
                          and objects_unchanged):
                    file_events += 1
                if not skip:
                    break
                offset += skip

            if {1, 2} <= control_actions:  # added, removed
                break
            arm()
        if not {1, 2} <= control_actions:
            pytest.fail("lab watcher did not observe the control file lifecycle", pytrace=False)
        assert file_events == 0, "unexpected lab file activity"
    finally:
        _CANCEL(directory, ctypes.byref(operation))
        discarded = _DWORD()
        _RESULT(directory, ctypes.byref(operation), ctypes.byref(discarded), 2000, False)
        _CLOSE(event)
        _CLOSE(directory)
