import io
import json
import re
import threading

import pytest

from gawblin import cli


class Terminal(io.StringIO):
    def __init__(self):
        super().__init__()
        self.frame = threading.Event()

    def isatty(self):
        return True

    def write(self, value):
        size = super().write(value)
        if "Scanning" in value or "Processing Git history" in value:
            self.frame.set()
        return size


@pytest.fixture
def interactive(monkeypatch, tmp_path):
    from gawblin import terminal

    monkeypatch.setattr(terminal, "_terminal_session_id", lambda: "test-session", raising=False)
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    for name in ("CI", "NO_COLOR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TERM", "xterm")
    def attach():
        stdout, stderr = Terminal(), Terminal()
        monkeypatch.setattr("sys.stdout", stdout)
        monkeypatch.setattr("sys.stderr", stderr)
        return stdout, stderr
    return attach


def test_banner_for_interactive_help(interactive):
    stdout, stderr = interactive()
    with pytest.raises(SystemExit) as result:
        cli.main(["--help"])
    assert result.value.code == 0
    assert "usage:" in stdout.getvalue()
    assert stderr.getvalue().count("GAWBLIN") == 1
    assert "\x1b[48;5;70m" in stderr.getvalue()


def test_welcome_has_no_report(interactive):
    stdout, stderr = interactive()
    assert cli.main(["welcome"]) == 0
    assert stdout.getvalue() == ""
    assert stderr.getvalue().count("GAWBLIN") == 1


def test_automatic_banner_once_per_terminal_session(interactive, monkeypatch):
    from gawblin import terminal

    stdout, stderr = interactive()
    assert cli.main([]) == 0
    with pytest.raises(SystemExit) as result:
        cli.main(["--help"])
    assert result.value.code == 0
    assert stdout.getvalue().count("usage:") == 2
    assert stderr.getvalue().count("GAWBLIN") == 1

    monkeypatch.setattr(terminal, "_terminal_session_id", lambda: "new-session")
    assert cli.main([]) == 0
    assert stderr.getvalue().count("GAWBLIN") == 2


def test_welcome_can_replay_banner_without_resetting_session(interactive):
    _, stderr = interactive()
    assert cli.main(["welcome"]) == 0
    assert cli.main([]) == 0
    assert stderr.getvalue().count("GAWBLIN") == 1
    assert cli.main(["welcome"]) == 0
    assert stderr.getvalue().count("GAWBLIN") == 2


def test_coin_rotates_and_oscillates():
    from gawblin.terminal import coin_frame

    frames = [coin_frame(t / 100) for t in range(0, 161, 10)]
    widths = [len(frame.lstrip()) for frame in frames]
    offsets = [len(frame) - len(frame.lstrip()) for frame in frames]
    assert widths[0] == widths[8] == max(widths)
    assert widths[4] < widths[0]
    assert offsets[4] > offsets[0] == offsets[8] > offsets[12]


def test_progress_updates_without_erasing_before_each_frame(interactive):
    from gawblin.terminal import TerminalUI

    _, stderr = interactive()
    with TerminalUI.detect().progress("Scanning"):
        assert stderr.frame.wait(2)
    active, final = stderr.getvalue().split("Scanning", 1)
    assert active.startswith("\r\x1b[38;5;")
    assert final.startswith("  0s\x1b[K")
    assert final.endswith("\r\x1b[2K")


@pytest.mark.parametrize(("encoding", "face"), [("utf-8", "❨ ⬥ ❩"), ("ascii", "( $ )")])
def test_progress_coin_uses_glyphs_the_terminal_can_encode(interactive, monkeypatch, encoding, face):
    from gawblin.terminal import TerminalUI

    interactive()

    class EncodedTerminal(Terminal):
        @property
        def encoding(self):
            return encoding

    stderr = EncodedTerminal()
    monkeypatch.setattr("sys.stderr", stderr)
    with TerminalUI.detect().progress("Scanning"):
        assert stderr.frame.wait(2)
    animation = stderr.getvalue()
    assert face in animation
    animation.encode(encoding)


@pytest.mark.parametrize("exception", [RuntimeError, KeyboardInterrupt])
def test_progress_stops_on_exception_or_interrupt(interactive, exception):
    from gawblin.terminal import TerminalUI

    _, stderr = interactive()
    with pytest.raises(exception), TerminalUI.detect().progress("Scanning"):
        assert stderr.frame.wait(2)
        raise exception()
    assert stderr.getvalue().endswith("\r\x1b[2K")


@pytest.mark.parametrize("policy", ["CI", "NO_COLOR", "TERM", "redirect", "broken", "narrow"])
def test_terminal_fallbacks(interactive, monkeypatch, policy):
    from os import terminal_size

    from gawblin.terminal import TerminalUI

    _, stderr = interactive()
    if policy == "redirect":
        monkeypatch.setattr("sys.stdout", io.StringIO())
    elif policy == "broken":
        def fail(_):
            raise OSError("closed")
        monkeypatch.setattr(stderr, "write", fail)
    elif policy == "narrow":
        monkeypatch.setattr("gawblin.terminal.shutil.get_terminal_size", lambda _: terminal_size((9, 20)))
    else:
        monkeypatch.setenv(policy, "dumb" if policy == "TERM" else "1")
    ui = TerminalUI.detect()
    ui.banner()
    with ui.progress("Scanning"):
        pass
    result = stderr.getvalue()
    if policy in {"CI", "redirect", "broken"}:
        assert result == ""
    elif policy == "narrow":
        assert result.splitlines()[0] == "GAWBLIN"
    else:
        assert "GAWBLIN" in result
        assert "\x1b[" not in result


def test_json_and_file_output_unchanged(interactive, monkeypatch, tmp_path):
    stdout, _ = interactive()
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: b"[]")
    assert cli.main(["scan", str(tmp_path), "--format", "json"]) == 0
    assert json.loads(stdout.getvalue())["findings"] == []
    destination = tmp_path / "findings.json"
    assert cli.main(["scan", str(tmp_path), "--format", "json", "--output", str(destination)]) == 0
    assert destination.read_text(encoding="utf-8").strip() == stdout.getvalue().strip()


def test_rewrite_progress_pauses_and_resumes_around_confirmation(interactive, monkeypatch, tmp_path):
    from gawblin.terminal import TerminalUI

    _, stderr = interactive()

    class Confirmation(Terminal):
        def readline(self, size=-1):
            assert not any(thread.name == "gawblin-progress" for thread in threading.enumerate())
            assert stderr.getvalue().endswith(f"Type {cli.CONFIRM_HISTORY} to proceed:\n")
            return cli.CONFIRM_HISTORY + "\n"

    def rewrite(path, findings, confirm, **options):
        assert stderr.frame.wait(2)
        stderr.frame.clear()
        assert confirm(cli.Preview((), 0, 0, None), tmp_path / "backup") == cli.CONFIRM_HISTORY
        assert stderr.frame.wait(2)

    monkeypatch.setattr("sys.stdin", Confirmation())
    monkeypatch.setattr(cli, "rewrite_history", rewrite)
    assert cli._history_action(
        str(tmp_path), [], [object()], None, dry_run=False, terminal=TerminalUI.detect(),
    ) == 0
    assert not any(thread.name == "gawblin-progress" for thread in threading.enumerate())



@pytest.mark.parametrize("ansi", [False, True])
def test_full_mascot_has_twelve_rows_and_fits(ansi, monkeypatch):
    from gawblin.terminal import TerminalUI

    stream = Terminal()
    monkeypatch.setattr(TerminalUI, "_columns", staticmethod(lambda: 48))
    TerminalUI(stream, ansi=ansi).banner()
    raw = stream.getvalue()
    visible = re.sub(r"\x1b\[[0-9;]*m", "", raw).splitlines()
    assert len(visible) == 13
    assert visible[-1].strip() == "GAWBLIN"
    assert all(len(line) <= 48 for line in visible)
    assert max(map(len, visible[:-1])) >= 44
    if ansi:
        assert all(f"\x1b[48;5;{color}m" in raw for color in (28, 70, 113, 220, 230))
    else:
        assert "\x1b" not in raw and "<>" in raw and "vv" in raw


@pytest.mark.parametrize("no_color", [False, True])
def test_windows_console_scope_works_without_env_hints(interactive, monkeypatch, no_color):
    from contextlib import contextmanager

    from gawblin import terminal

    _, stderr = interactive()
    for name in ("TERM", "WT_SESSION", "ANSICON"):
        monkeypatch.delenv(name, raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(terminal, "_IS_WINDOWS", True, raising=False)
    monkeypatch.setattr(terminal.TerminalUI, "_columns", staticmethod(lambda: 48))
    events = []

    @contextmanager
    def virtual_terminal(stream):
        assert stream is stderr
        events.append("enabled")
        try:
            yield True
        finally:
            events.append("restored")

    monkeypatch.setattr(terminal, "_windows_vt", virtual_terminal, raising=False)
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert events == ([] if no_color else ["enabled", "restored"])
    assert ("\x1b[" in stderr.getvalue()) is not no_color
