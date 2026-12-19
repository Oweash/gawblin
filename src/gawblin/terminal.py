"""Presentation for interactive sessions. Reports use the normal output path."""

import hashlib
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from itertools import groupby
from pathlib import Path
from typing import TextIO

_IS_WINDOWS = os.name == "nt"
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004

# Pixel colors are paired with ASCII glyphs for color-free terminals.
_PALETTE = {
    ".": (None, "  "),
    "s": (22, "##"),    # Forest outline
    "g": (70, "++"),    # Leaf green
    "h": (113, "=="),   # Highlight
    "l": (107, "//"),   # Rim light
    "d": (28, "%%"),    # Brow and nose shadow
    "e": (236, ".."),   # Eyesocket
    "a": (220, "<>"),   # Amber iris
    "m": (235, "--"),   # Mouth
    "t": (230, "vv"),   # Ivory tusk
}

# Draw the left half from ear tip to nose. Mirror it across the center line.
_HALF_FACE = (
    ".........hgg",
    "........hggg",
    "l......hgggg",
    "shl...hggglg",
    "ssghhhgglghs",
    ".sgggsgsdeeg",
    "..sggggdaegs",
    "...sggggsglh",
    "....sggsddgs",
    ".....sgtmmmd",
    "......sgtmmm",
    ".......ssggg",
)
_FACE = tuple(half + half[::-1] for half in _HALF_FACE)

_RESET = "\x1b[0m"
_CLEAR = "\r\x1b[2K"
_FRAMES = ("( $ )", "( $ )", "($ )", "($)", "()", "||", "|", "||", "()", "($)", "( $)", "( $ )")
_COIN_GLYPHS = str.maketrans("($)|", "❨⬥❩❘")
_GOLD_SHADES = (220, 221, 222, 221, 220, 214, 178, 178, 214, 220, 221, 222)
_FRAME_RATE = 15


def _windows_console_id() -> str | None:
    """Find the oldest attached console process, including across launcher invocations."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    processes = kernel.GetConsoleProcessList
    processes.argtypes = (ctypes.POINTER(wintypes.DWORD), wintypes.DWORD)
    processes.restype = wintypes.DWORD
    open_process = kernel.OpenProcess
    open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_process.restype = wintypes.HANDLE
    process_times = kernel.GetProcessTimes
    process_times.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    process_times.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL

    pids = (wintypes.DWORD * 16)()
    count = processes(pids, len(pids))
    if count > len(pids):
        pids = (wintypes.DWORD * count)()
        count = processes(pids, len(pids))
    if not 0 < count <= len(pids):
        return None

    started = []
    for pid in pids[:count]:
        handle = open_process(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            continue
        try:
            creation, exit_time, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
            if process_times(handle, creation, exit_time, kernel_time, user_time):
                timestamp = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                started.append((timestamp, pid))
        finally:
            close(handle)
    if not started:
        return None
    timestamp, pid = min(started)
    return f"windows:{pid}:{timestamp}"


def _terminal_session_id() -> str | None:
    if _IS_WINDOWS:
        return _windows_console_id()
    # The session leader and its start time distinguish reused tty/PID values.
    tty = os.ttyname(sys.stderr.fileno())
    sid = os.getsid(0)
    started = subprocess.check_output(
        ["ps", "-p", str(sid), "-o", "lstart="],
        stderr=subprocess.DEVNULL, text=True, timeout=1,
        env={**os.environ, "LC_ALL": "C"},
    ).strip()
    return f"posix:{os.getuid()}:{tty}:{sid}:{started}" if started else None


def _claim_session_banner() -> bool:
    try:
        session = _terminal_session_id()
        if session:
            digest = hashlib.sha256(session.encode()).hexdigest()
            namespace = "gawblin-terminal" if _IS_WINDOWS else f"gawblin-terminal-{os.getuid()}"
            directory = Path(tempfile.gettempdir()) / namespace
            directory.mkdir(mode=0o700, exist_ok=True)
            (directory / digest).touch(mode=0o600, exist_ok=False)
            return True
    except FileExistsError:
        return False
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    # An unidentifiable session can still request the banner explicitly.
    return False


def _mascot_row(pixels: str, scale: int, *, ansi: bool) -> str:
    pixels = pixels.rstrip(".")
    if not ansi:
        return "".join(_PALETTE[pixel][1][:scale] for pixel in pixels)
    runs = []
    for pixel, group in groupby(pixels):
        color, _ = _PALETTE[pixel]
        background = "\x1b[49m" if color is None else f"\x1b[48;5;{color}m"
        runs.append(background + " " * (scale * sum(1 for _ in group)))
    return "".join(runs) + _RESET


@contextmanager
def _windows_vt(stream: TextIO) -> Iterator[bool]:
    """Enable VT on the real output handle, restoring its original flags."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    try:
        handle = msvcrt.get_osfhandle(stream.fileno())
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_mode = kernel.GetConsoleMode
        get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        get_mode.restype = wintypes.BOOL
        set_mode = kernel.SetConsoleMode
        set_mode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        set_mode.restype = wintypes.BOOL
        mode = wintypes.DWORD()
        available = bool(get_mode(handle, ctypes.byref(mode)))
        changed = available and not (mode.value & _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        if changed:
            available = bool(set_mode(handle, mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    except (AttributeError, OSError, ValueError):
        available = changed = False
    try:
        yield available
    finally:
        if available and changed:
            set_mode(handle, mode.value)


def coin_frame(elapsed: float) -> str:
    """One rotation every 0.8 s and one horizontal sweep every 1.6 s."""
    rotation = _coin_angle(elapsed)
    offset = round(2 + 2 * math.sin(math.tau * elapsed / 1.6))
    return " " * offset + _FRAMES[rotation]


def _coin_angle(elapsed: float) -> int:
    return int(elapsed * _FRAME_RATE) % len(_FRAMES)


class TerminalUI:
    def __init__(self, stream: TextIO | None, *, ansi: bool):
        self._stream = stream
        self._ansi = ansi
        self._stop = None
        self._label = None

    @classmethod
    def detect(cls) -> "TerminalUI":
        try:
            interactive = sys.stdout.isatty() and sys.stderr.isatty()
        except (AttributeError, OSError, ValueError):
            interactive = False
        if not interactive or os.environ.get("CI"):
            return cls(None, ansi=False)
        term = os.environ.get("TERM", "")
        ansi = term != "dumb" and not os.environ.get("NO_COLOR")
        if _IS_WINDOWS and not term:
            ansi = ansi and bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON"))
        return cls(sys.stderr, ansi=ansi)

    @contextmanager
    def session(self) -> Iterator[None]:
        if (not _IS_WINDOWS or self._stream is None
                or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb"):
            yield
            return
        with _windows_vt(self._stream) as available:
            original = self._ansi
            self._ansi = original or available
            try:
                yield
            finally:
                self._ansi = original

    def _write(self, value: str) -> bool:
        if self._stream is None:
            return False
        try:
            self._stream.write(value)
            self._stream.flush()
        except (OSError, ValueError):
            return False
        return True

    @staticmethod
    def _columns() -> int:
        # Leave one column unused so terminals do not auto-wrap the frame.
        return max(0, shutil.get_terminal_size((80, 24)).columns - 1)

    def banner(self) -> None:
        if self._stream is None:
            return
        width = self._columns()
        portrait_width = len(_FACE[0])
        if width < portrait_width:
            self._write("GAWBLIN"[:width] + "\n")
            return
        scale = 2 if width >= 2 * portrait_width else 1
        portrait = [_mascot_row(row, scale, ansi=self._ansi) for row in _FACE]
        gap = " " * ((scale * portrait_width - len("GAWBLIN")) // 2)
        wordmark = "\x1b[1;92mGAWBLIN" + _RESET if self._ansi else "GAWBLIN"
        self._write("\n".join([*portrait, gap + wordmark]) + "\n")

    def session_banner(self, *, explicit: bool = False) -> None:
        if self._stream is not None and (_claim_session_banner() or explicit):
            self.banner()

    def _start_animation(self, label: str) -> None:
        stop = threading.Event()
        started = time.monotonic()
        try:
            "❨⬥❩❘".encode(getattr(self._stream, "encoding", None) or "ascii")
            use_coin_glyphs = True
        except (LookupError, UnicodeEncodeError):
            use_coin_glyphs = False

        def render() -> None:
            while not stop.is_set():
                width = self._columns()
                elapsed = time.monotonic() - started
                if width >= 12:
                    coin = coin_frame(elapsed)
                    if use_coin_glyphs:
                        coin = coin.translate(_COIN_GLYPHS)
                    coin = coin.ljust(9)
                    gold = f"\x1b[38;5;{_GOLD_SHADES[_coin_angle(elapsed)]}m"
                    remaining = width - 10
                    timer = f"  {int(elapsed)}s"
                    if len(label) + len(timer) > remaining:
                        timer = ""
                    line = f"{gold}{coin}{_RESET} {label[:remaining]}{timer}"
                else:
                    line = label[:width]
                if not self._write("\r" + line + "\x1b[K"):
                    break
                stop.wait(1 / _FRAME_RATE)

        worker = threading.Thread(target=render, name="gawblin-progress", daemon=True)
        try:
            worker.start()
        except RuntimeError:
            return

        def finish() -> None:
            stop.set()
            worker.join()
            self._write(_CLEAR)

        self._stop = finish

    def _stop_animation(self) -> None:
        if self._stop is not None:
            finish, self._stop = self._stop, None
            finish()

    @contextmanager
    def progress(self, label: str) -> Iterator[None]:
        if self._stream is None:
            yield
            return
        if not self._ansi:
            self._write(label[:self._columns()] + "\n")
            yield
            return
        self._label = label
        self._start_animation(label)
        try:
            yield
        finally:
            self._label = None
            self._stop_animation()

    @contextmanager
    def pause(self) -> Iterator[None]:
        label = self._label
        self._label = None
        self._stop_animation()
        try:
            yield
        finally:
            if label is not None:
                self._label = label
                self._start_animation(label)
