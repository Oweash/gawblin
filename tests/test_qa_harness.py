"""Exercises the test harness without scanning or modifying Git repositories."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import conftest as qa
import pytest


def test_collection_starts_no_external_processes():
    script = """
import sys
import pytest

attempts = []
events = {"subprocess.Popen", "os.system", "os.startfile", "os.exec", "os.spawn"}
def block(event, args):
    if event in events:
        attempts.append(event)
        raise RuntimeError("collection attempted to launch a process")

sys.addaudithook(block)
result = pytest.main(["-p", "no:cacheprovider", "--collect-only", "-q"])
if attempts:
    sys.exit(97)
sys.exit(result)
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode == 97:
        pytest.fail("collection attempted to launch a process", pytrace=False)
    if result.returncode != 0:
        pytest.fail("instrumented collection failed", pytrace=False)


def test_existing_lab_is_refused(tmp_path):
    root = tmp_path / "harness"
    root.mkdir()
    existing = root / "LAB-active"
    existing.mkdir()
    marker = existing / "foreign"
    marker.touch()

    with pytest.raises(RuntimeError, match="active lab already exists"):
        qa.LabManager(root).allocate()

    assert marker.is_file()


def test_git_path_list_separator_is_refused_before_allocation(tmp_path):
    root = tmp_path / f"unsafe{os.pathsep}root"
    with pytest.raises(RuntimeError, match="path-list separator"):
        qa.LabManager(root)

    assert not list(tmp_path.iterdir())


def test_one_lab_at_a_time_with_fresh_directory_names(tmp_path):
    root = tmp_path / "harness"
    manager = qa.LabManager(root)
    active = manager.allocate()
    with pytest.raises(RuntimeError, match="active lab already exists"):
        qa.LabManager(root).allocate()
    manager.finish(active)

    fresh = manager.allocate()
    manager.finish(fresh)
    assert fresh.root != active.root
    assert not list(root.iterdir())


def test_windows_reparse_attribute_is_refused(tmp_path, monkeypatch):
    root = tmp_path / "harness"
    root.mkdir()
    original_lstat = Path.lstat

    def lstat(path):
        if path == root:
            return type(
                "ReparsePoint",
                (),
                {"st_mode": 0o040000, "st_file_attributes": 0x400},
            )()
        return original_lstat(path)

    with monkeypatch.context() as mocked:
        mocked.setattr(Path, "lstat", lstat)
        with pytest.raises(RuntimeError, match="reparse point"):
            qa.LabManager(root).allocate()

    assert not (root / "LAB-active").exists()


def test_failed_cleanup_blocks_the_next_allocation(tmp_path, monkeypatch):
    root = tmp_path / "harness"
    manager = qa.LabManager(root)
    active = manager.allocate()

    def deny_removal(lab):
        assert lab is active
        raise OSError("simulated sharing violation")

    with monkeypatch.context() as mocked:
        cleanup = "_clean_windows" if os.name == "nt" else "_clean_posix"
        mocked.setattr(qa, cleanup, deny_removal)
        with pytest.raises(RuntimeError, match="cleanup failed"):
            manager.finish(active)

    assert active.root.exists()
    qa.shutil.rmtree(active.root)
    with pytest.raises(RuntimeError, match="previous lab failed"):
        manager.allocate()


def test_owned_lab_is_cleaned_before_next_allocation(tmp_path):
    manager = qa.LabManager(tmp_path / "harness")
    active = manager.allocate()
    synthetic = active.repo / "synthetic.txt"
    synthetic.write_text("fixture data", encoding="ascii")
    synthetic.chmod(0o444)
    active.backup.mkdir()
    manager.finish(active)

    assert not active.root.exists()
    fresh = manager.allocate()
    assert not list(fresh.repo.iterdir())
    manager.finish(fresh)


def test_low_disk_space_cannot_allocate(tmp_path, monkeypatch):
    root = tmp_path / "harness"
    usage = shutil.disk_usage(tmp_path)
    with monkeypatch.context() as mocked:
        mocked.setattr(qa.shutil, "disk_usage", lambda _: usage._replace(free=0))
        with pytest.raises(RuntimeError, match="insufficient free disk space"):
            qa.LabManager(root).allocate()
    assert not (root / "LAB-active").exists()


def test_lab_contains_temporary_paths(lab, tmp_path):
    assert tmp_path == lab.scratch
    assert Path(tempfile.gettempdir()) == lab.scratch
    assert all(Path(os.environ[name]) == lab.scratch for name in ("TEMP", "TMP", "TMPDIR"))
    assert os.environ["GIT_ALLOW_PROTOCOL"] == "file"


def test_missing_tool_skips_clearly_in_development(require_tool, pytestconfig, monkeypatch):
    monkeypatch.setattr(qa.shutil, "which", lambda _: None)
    monkeypatch.setattr(pytestconfig.option, "require_tools", False)
    with pytest.raises(pytest.skip.Exception, match="git is unavailable or its version probe failed"):
        require_tool("git")


def test_synthetic_tokens_are_redacted(lab):
    token = lab.fake_token("qa_", 36)
    expected = "output: [synthetic value omitted], [synthetic value omitted]"
    if lab.redact(f"output: {token}, {token}") != expected:
        pytest.fail("a registered synthetic token was retained", pytrace=False)


@pytest.mark.skipif(os.name != "nt", reason="requires Windows rename sharing semantics")
@pytest.mark.parametrize("rename_ancestor", [False, True])
def test_cleanup_blocks_lab_rename_after_marker_read(tmp_path, monkeypatch, rename_ancestor):
    manager = qa.LabManager(tmp_path / "harness")
    active = manager.allocate()
    protected = active.root.parent if rename_ancestor else active.root
    moved = protected.with_name("moved")
    original_read = Path.read_text
    rename_blocked = []

    def read_and_try_rename(path, *args, **kwargs):
        value = original_read(path, *args, **kwargs)
        if path == active.root / ".qa-owner":
            try:
                protected.rename(moved)
            except PermissionError:
                rename_blocked.append(True)
            else:
                moved.rename(protected)
        return value

    with monkeypatch.context() as mocked:
        mocked.setattr(Path, "read_text", read_and_try_rename)
        manager.finish(active)
    assert rename_blocked == [True]
    assert not active.root.exists()


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX directory descriptors")
def test_cleanup_leaves_replacement_lab_at_original_path(tmp_path, monkeypatch):
    manager = qa.LabManager(tmp_path / "harness")
    active = manager.allocate()
    moved = tmp_path / "moved"
    original_open = os.open

    def replace_before_open(path, *args, **kwargs):
        if path in (active.root.parent, active.root.name) and not moved.exists():
            active.root.rename(moved)
            active.root.mkdir()
            (active.root / "foreign").write_text("keep", encoding="ascii")
        return original_open(path, *args, **kwargs)

    with monkeypatch.context() as mocked:
        mocked.setattr(os, "open", replace_before_open)
        with pytest.raises(RuntimeError, match="cleanup failed"):
            manager.finish(active)

    assert (active.root / "foreign").read_text(encoding="ascii") == "keep"
    assert (moved / ".qa-owner").is_file()
    with pytest.raises(RuntimeError, match="previous lab failed"):
        manager.allocate()


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX directory descriptors")
def test_cleanup_leaves_replacement_file_after_tree_verification(tmp_path, monkeypatch):
    manager = qa.LabManager(tmp_path / "harness")
    active = manager.allocate()
    leaf = active.scratch / "leaf"
    leaf.write_text("owned", encoding="ascii")
    moved = tmp_path / "moved"
    inspect = qa._inspect_posix_tree

    def replace_after_inspection(fd, device):
        size, entries = inspect(fd, device)
        if ".qa-owner" in entries:
            leaf.rename(moved)
            leaf.write_text("keep", encoding="ascii")
        return size, entries

    with monkeypatch.context() as mocked:
        mocked.setattr(qa, "_inspect_posix_tree", replace_after_inspection)
        with pytest.raises(RuntimeError, match="cleanup failed"):
            manager.finish(active)

    assert leaf.read_text(encoding="ascii") == "keep"
    assert moved.read_text(encoding="ascii") == "owned"


def _run_isolated_suite(lab, source, *args):
    sandbox = lab.scratch / "isolated-suite"
    sandbox.mkdir()
    shutil.copyfile(qa.__file__, sandbox / "conftest.py")
    helper = Path(qa.__file__).with_name("_qa_win_cleanup.py")
    if helper.is_file():
        shutil.copyfile(helper, sandbox / helper.name)
    (sandbox / "test_safety.py").write_text(source, encoding="utf-8")
    env = {
        **os.environ,
        "GAWBLIN_QA_ROOT": str(sandbox / "labs"),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTEST_ADDOPTS": "",
    }
    result = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", *args],
        cwd=sandbox, env=env, capture_output=True, text=True, timeout=30, check=False,
    )
    return result, sandbox


@pytest.mark.parametrize("consumed", ["captured", "checked", "caught"])
def test_report_redacts_canary_and_stops_before_next_lab(lab, consumed):
    consume = {
        "captured": "",
        "checked": "lab.require_safe_evidence(capsys.readouterr().out)",
        "caught": "try:\n        lab.require_safe_evidence(capsys.readouterr().out)"
        "\n    except RuntimeError:\n        pass",
    }[consumed]
    result, sandbox = _run_isolated_suite(lab, f"""
from pathlib import Path

def test_expose(lab{", capsys" if consume else ""}):
    print(lab.fake_token("qa_private_", 36))
    {consume}

def test_next():
    Path("next-ran").touch()
""")
    output = result.stdout + result.stderr
    if re.search(r"qa_private_[0-9A-Za-z]{36}", output):
        pytest.fail("QA emitted unsanitized test evidence", pytrace=False)
    assert result.returncode != 0
    assert "QA stopped after synthetic evidence exposure" in output
    if not consume:
        assert "[synthetic value omitted]" in output
    assert not (sandbox / "next-ran").exists()
    assert not list((sandbox / "labs").iterdir())


@pytest.mark.parametrize("attempt", [
    'socket.getaddrinfo("qa.example.invalid", 443)',
    'socket.socket().connect(("127.0.0.1", 1))',
])
def test_network_attempt_stops_before_next_lab(lab, attempt):
    result, sandbox = _run_isolated_suite(lab, f"""
from pathlib import Path
import socket

def test_attempt():
    try:
        {attempt}
    except RuntimeError:
        pass

def test_next():
    Path("next-ran").touch()
""")
    assert result.returncode != 0
    assert "QA stopped after a real network attempt" in result.stdout + result.stderr
    assert not (sandbox / "next-ran").exists()


@pytest.mark.parametrize("flags", [
    ("-s",), ("--capture=tee-sys",), ("--capture=sys",),
    ("-o", "log_cli=true"), ("--log-cli-level=INFO",), ("--log-file=test.log",),
])
def test_capture_bypasses_are_refused(lab, flags):
    result, sandbox = _run_isolated_suite(lab, """
from pathlib import Path

Path("collected").touch()

def test_never():
    pass
""", *flags)
    assert result.returncode != 0
    assert "QA requires fd capture and disables live and file logging" in (
        result.stdout + result.stderr
    )
    assert not (sandbox / "collected").exists()


def test_strict_missing_tool_stops_before_other_tests_skip(lab):
    result, sandbox = _run_isolated_suite(lab, """
from pathlib import Path
import conftest

def test_first(require_tool, monkeypatch):
    monkeypatch.setattr(conftest.shutil, "which", lambda _: None)
    require_tool("git")

def test_second():
    Path("next-ran").touch()
""", "--require-tools")
    assert result.returncode != 0
    assert "git is unavailable or its version probe failed" in result.stdout + result.stderr
    assert not (sandbox / "next-ran").exists()


def test_git_discovery_stops_at_lab_root(lab, require_tool, monkeypatch):
    git = require_tool("git")
    parent = lab.root.parent
    assert not (parent / ".git").exists()
    # An inert simulated outer repo, inside the separately owned test workspace.
    # Use an inner harness so the outer suite's QA root is never a Git worktree.
    result, sandbox = _run_isolated_suite(lab, f"""
import subprocess
from pathlib import Path

def test_inner(lab):
    git = {git!r}
    outer = lab.root.parent.parent
    assert subprocess.run([git, "init", str(outer)], capture_output=True).returncode == 0
    try:
        result = subprocess.run(
            [git, "-C", str(lab.scratch), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, timeout=10,
        )
        assert result.returncode != 0
    finally:
        # The outer QA harness removes this small synthetic Git repo.
        assert (Path(outer) / ".git").is_dir()
""")
    if result.returncode != 0:
        pytest.fail("a lab discovered its enclosing synthetic Git repository", pytrace=False)
    assert (sandbox / ".git").is_dir()
