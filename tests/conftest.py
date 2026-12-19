"""Offline pytest entry point with a single owned disposable lab."""

import hashlib
import os
import secrets
import shutil
import socket
import stat
import string
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest

_LOCK_NAME = "LAB-active"
_LEGACY_QUARANTINE_NAME = "LAB-cleaning"
_MARKER_NAME = ".qa-owner"
_LAB_BUDGET = 32 * 1024**2
_DISK_RESERVE = 5 * 1024**3
_TOOL_ARGS = {"git": ("--version",), "gitleaks": ("version",)}
_REDACTION = "[synthetic value omitted]"
_EVIDENCE_STOP = "QA stopped after synthetic evidence exposure"


class EvidenceExposure(RuntimeError):
    """A test consumed captured evidence that includes a synthetic token."""


def _safe_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise RuntimeError("QA lab contains a symlink or reparse point")
    return info


def _check_directory_chain(path):
    for part in (*reversed(path.parents), path):
        if not stat.S_ISDIR(_safe_stat(part).st_mode):
            raise RuntimeError("QA lab path is not a directory")


def _tree_size(path):
    info = _safe_stat(path)
    if stat.S_ISDIR(info.st_mode):
        return sum(_tree_size(child) for child in path.iterdir())
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("QA lab contains a special file")
    return info.st_size


def _verify_owned_tree(active):
    info = _safe_stat(active.root)
    if active.identity != (info.st_dev, info.st_ino):
        raise RuntimeError("QA lab directory identity changed")
    size = _tree_size(active.root)
    marker = active.root / _MARKER_NAME
    if _safe_stat(marker).st_size != len(active.owner):
        raise RuntimeError("invalid QA lab ownership marker")
    if marker.read_text(encoding="ascii") != active.owner:
        raise RuntimeError("invalid QA lab ownership marker")
    return size


def _remove_windows_tree(root, handle):
    from _qa_win_cleanup import protect, remove

    info = _safe_stat(root)
    if stat.S_ISDIR(info.st_mode):
        for child in sorted(root.iterdir(), key=lambda path: path.name == _MARKER_NAME):
            with protect(child, delete=True) as child_handle:
                _remove_windows_tree(child, child_handle)
    elif not stat.S_ISREG(info.st_mode):
        raise RuntimeError("QA lab contains a special file")
    remove(handle)


def _clean_windows(active):
    from _qa_win_cleanup import protect

    with ExitStack() as handles:
        for part in reversed(active.root.parents):
            handles.enter_context(protect(part))
            if not stat.S_ISDIR(_safe_stat(part).st_mode):
                raise RuntimeError("QA lab path is not a directory")
        root_handle = handles.enter_context(protect(active.root, delete=True))
        size = _verify_owned_tree(active)
        _remove_windows_tree(active.root, root_handle)
        return size


@contextmanager
def _open_posix_directory(parent_fd, name, expected=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if expected is not None and expected != (info.st_dev, info.st_ino):
            raise RuntimeError("QA lab directory identity changed")
        yield fd
    finally:
        os.close(fd)


def _check_posix_entry(parent_fd, name, expected):
    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if (info.st_dev, info.st_ino) != expected:
        raise RuntimeError("QA lab entry identity changed")


def _inspect_posix_tree(fd, device):
    size = 0
    entries = {}
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        identity = (info.st_dev, info.st_ino)
        if info.st_dev != device:
            raise RuntimeError("QA lab contains a mounted filesystem")
        if stat.S_ISDIR(info.st_mode):
            with _open_posix_directory(fd, name, identity) as child_fd:
                count, children = _inspect_posix_tree(child_fd, device)
            entries[name] = (identity, children)
            size += count
        elif stat.S_ISREG(info.st_mode):
            entries[name] = (identity, None)
            size += info.st_size
        else:
            raise RuntimeError("QA lab contains a symlink or special file")
    return size, entries


def _check_posix_marker(fd, active):
    marker_fd = os.open(_MARKER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(marker_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != len(active.owner):
            raise RuntimeError("invalid QA lab ownership marker")
        if os.read(marker_fd, len(active.owner) + 1) != active.owner.encode("ascii"):
            raise RuntimeError("invalid QA lab ownership marker")
    finally:
        os.close(marker_fd)


def _remove_posix_tree(parent_fd, name, identity, fd, entries):
    _check_posix_entry(parent_fd, name, identity)
    if set(os.listdir(fd)) != entries.keys():
        raise RuntimeError("QA lab contents changed during cleanup")
    for child in sorted(entries, key=lambda candidate: candidate == _MARKER_NAME):
        expected, children = entries[child]
        if children is None:
            _check_posix_entry(fd, child, expected)
            os.unlink(child, dir_fd=fd)
        else:
            with _open_posix_directory(fd, child, expected) as child_fd:
                _remove_posix_tree(fd, child, expected, child_fd, children)
    _check_posix_entry(parent_fd, name, identity)
    os.rmdir(name, dir_fd=parent_fd)


def _clean_posix(active):
    # POSIX unlink and rmdir operate by name. These checks assume a private
    # workspace with no concurrent writers other than cooperating QA sessions.
    # Directory descriptors prevent traversal through replaced path components.
    with ExitStack() as directories:
        parent_fd = None
        for component in active.root.parent.parts:
            parent_fd = directories.enter_context(_open_posix_directory(parent_fd, component))
        name = active.root.name
        with _open_posix_directory(parent_fd, name, active.identity) as fd:
            _check_posix_marker(fd, active)
            size, entries = _inspect_posix_tree(fd, active.identity[0])
            _remove_posix_tree(parent_fd, name, active.identity, fd, entries)
            return size


@dataclass
class Lab:
    root: Path
    owner: str = field(repr=False)
    identity: tuple[int, int] = field(repr=False)
    _canaries: list[str] = field(default_factory=list, repr=False)
    _evidence_exposed: bool = field(default=False, init=False, repr=False)

    @property
    def repo(self):
        return self.root / "repo"

    @property
    def scratch(self):
        return self.root / "scratch"

    @property
    def backup(self):
        return self.root / "repo.mirror-backup"

    def fake_token(self, prefix, length, alphabet=string.ascii_letters + string.digits):
        value = prefix + "".join(secrets.choice(alphabet) for _ in range(length))
        self._canaries.append(value)
        return value

    def redact(self, value):
        for token in self._canaries:
            value = value.replace(token, _REDACTION)
        return value

    def require_safe_evidence(self, *values):
        if any(token in value for token in self._canaries for value in values):
            self._evidence_exposed = True
            raise EvidenceExposure(_EVIDENCE_STOP)


class LabManager:
    def __init__(self, root):
        root = Path(root)
        if ".." in root.parts:
            raise RuntimeError("QA lab path contains a parent traversal")
        self.root = root.absolute()
        if os.pathsep in str(self.root):
            raise RuntimeError("QA lab path contains a Git path-list separator")
        self.lock = self.root / _LOCK_NAME
        self.lock_identity = None
        self.active = None
        self.failed = False

    def allocate(self):
        if self.failed:
            raise RuntimeError("previous lab failed; QA cannot continue")
        _check_directory_chain(self.root.parent)
        if not os.path.lexists(self.root):
            self.root.mkdir(mode=0o700, exist_ok=True)
        _check_directory_chain(self.root)
        if os.name == "posix":
            info = _safe_stat(self.root)
            if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise RuntimeError("QA lab root must be owned by its user and privately writable")
        if shutil.disk_usage(self.root).free < _DISK_RESERVE + _LAB_BUDGET:
            self.failed = True
            raise RuntimeError("insufficient free disk space for QA lab")
        if os.path.lexists(self.root / _LEGACY_QUARANTINE_NAME):
            raise RuntimeError("previous QA cleanup is incomplete")
        try:
            self.lock.mkdir(mode=0o700)
        except FileExistsError:
            _safe_stat(self.lock)
            raise RuntimeError("active lab already exists") from None

        try:
            lock_info = _safe_stat(self.lock)
            self.lock_identity = (lock_info.st_dev, lock_info.st_ino)
            path = Path(tempfile.mkdtemp(prefix="LAB-", dir=self.root))
            info = _safe_stat(path)
            active = Lab(path, secrets.token_hex(16), (info.st_dev, info.st_ino))
            with (path / _MARKER_NAME).open("x", encoding="ascii") as marker:
                marker.write(active.owner)
            active.repo.mkdir()
            active.scratch.mkdir()
        except (OSError, RuntimeError):
            self.failed = True
            raise RuntimeError("QA lab initialization failed") from None
        self.active = active
        return active

    def finish(self, active):
        try:
            if active is not self.active or active.root.parent != self.root:
                raise RuntimeError("QA lab is not owned by this session")
            lock_info = _safe_stat(self.lock)
            if self.lock_identity != (lock_info.st_dev, lock_info.st_ino):
                raise RuntimeError("QA lab lock identity changed")
            clean = _clean_windows if os.name == "nt" else _clean_posix
            size = clean(active)
            if os.path.lexists(active.root):
                raise RuntimeError("QA lab is still present")
            lock_info = _safe_stat(self.lock)
            if self.lock_identity != (lock_info.st_dev, lock_info.st_ino):
                raise RuntimeError("QA lab lock identity changed")
            self.lock.rmdir()
        except (OSError, RuntimeError, UnicodeError):
            self.failed = True
            raise RuntimeError("QA lab cleanup failed; QA cannot continue") from None
        self.active = None
        try:
            free_bytes = shutil.disk_usage(self.root).free
        except OSError:
            self.failed = True
            raise RuntimeError("QA lab disk verification failed; QA cannot continue") from None
        if size > _LAB_BUDGET or free_bytes < _DISK_RESERVE:
            self.failed = True
            raise RuntimeError("QA lab exceeded its disk budget; QA cannot continue")


def pytest_addoption(parser):
    parser.addoption(
        "--require-tools",
        action="store_true",
        help="Fail when an external tool required by a selected test cannot start.",
    )


def pytest_configure(config):
    file_log = config.getoption("log_file", default=None)
    live_log = config.getoption("log_cli_level", default=None)
    try:
        file_log = file_log or config.getini("log_file")
        live_log = live_log or config.getini("log_cli_level") or config.getini("log_cli")
    except ValueError:
        pass  # The built-in logging plugin was disabled.
    if config.getoption("capture") != "fd" or file_log or live_log:
        raise pytest.UsageError("QA requires fd capture and disables live and file logging")


@pytest.fixture(scope="session")
def _lab_manager(pytestconfig):
    configured_root = os.environ.get("GAWBLIN_QA_ROOT")
    if configured_root:
        return LabManager(configured_root)
    project = hashlib.sha256(os.fsencode(pytestconfig.rootpath)).hexdigest()[:16]
    return LabManager(Path(tempfile.gettempdir()) / f"gawblin-qa-{project}")


@pytest.fixture(autouse=True)
def lab(request, _lab_manager, monkeypatch):
    try:
        active = _lab_manager.allocate()
    except (OSError, RuntimeError):
        request.session.shouldfail = "QA lab allocation failed"
        raise
    request.node._qa_lab = active
    try:
        with monkeypatch.context() as isolated:
            for name in ("TMP", "TEMP", "TMPDIR"):
                isolated.setenv(name, str(active.scratch))
            isolated.setattr(tempfile, "tempdir", str(active.scratch))
            for name in tuple(os.environ):
                if name.startswith("GIT_"):
                    isolated.delenv(name)
            isolated.setenv("GIT_CONFIG_NOSYSTEM", "1")
            isolated.setenv("GIT_CONFIG_GLOBAL", os.devnull)
            isolated.setenv("GIT_TEMPLATE_DIR", str(active.scratch))
            isolated.setenv("GIT_ALLOW_PROTOCOL", "file")
            isolated.setenv("GIT_CEILING_DIRECTORIES", str(active.root))
            yield active
    finally:
        try:
            _lab_manager.finish(active)
        except RuntimeError:
            request.session.shouldfail = "QA lab cleanup or disk verification failed"
            raise


@pytest.fixture
def tmp_path(lab):
    return lab.scratch


@pytest.fixture(autouse=True)
def _deny_network(monkeypatch, request):
    def deny(*args, **kwargs):
        request.session.shouldfail = "QA stopped after a real network attempt"
        raise RuntimeError("real networking is disabled in QA; use an HTTP double")

    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "gethostbyname", deny)
    monkeypatch.setattr(socket, "gethostbyname_ex", deny)
    monkeypatch.setattr(socket, "gethostbyaddr", deny)
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket.socket, "sendto", deny)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    active = getattr(item, "_qa_lab", None)
    if active is None:
        return
    safe_sections = [
        (active.redact(name), active.redact(body)) for name, body in report.sections
    ]
    exposed = safe_sections != report.sections
    report.sections = safe_sections
    if report.longrepr is not None:
        rendered = str(report.longrepr)
        redacted = active.redact(rendered)
        if rendered != redacted:
            report.longrepr = redacted
            exposed = True
    if exposed or active._evidence_exposed:
        active._evidence_exposed = False
        item.session.shouldfail = _EVIDENCE_STOP
        report.outcome = "failed"
        if report.longrepr is None:
            report.longrepr = item.session.shouldfail


@pytest.fixture
def require_tool(request, lab, monkeypatch):
    """Return a tool path after a runtime-only version probe."""
    checked = {}

    def require(name):
        if name in checked:
            return checked[name]
        if name == "git-filter-repo":
            executable = require("git")
            argv = [executable, "filter-repo", "--version"]
        else:
            if name not in _TOOL_ARGS:
                pytest.fail("unknown QA tool requested", pytrace=False)
            executable = shutil.which(name)
            if executable is None and name == "gitleaks" and os.name == "nt":
                installed = Path.home() / "bin" / "gitleaks.exe"
                if installed.is_file():
                    executable = str(installed)
                    monkeypatch.setenv("PATH", str(installed.parent), prepend=os.pathsep)
            argv = [executable, *_TOOL_ARGS[name]] if executable else []

        if argv:
            try:
                result = subprocess.run(
                    argv, cwd=lab.scratch, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=False, timeout=10,
                )
                if result.returncode == 0:
                    checked[name] = executable
                    return executable
            except (OSError, subprocess.TimeoutExpired):
                pass
        reason = f"{name} is unavailable or its version probe failed"
        if request.config.getoption("--require-tools"):
            request.session.shouldfail = reason
            pytest.fail(reason, pytrace=False)
        pytest.skip(reason)

    return require


@pytest.fixture
def git_repo(lab, require_tool):
    git = require_tool("git")

    def run(*args):
        try:
            result = subprocess.run(
                [git, *args], cwd=lab.repo, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, check=False, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            pytest.fail("Git fixture command could not complete", pytrace=False)
        if result.returncode:
            pytest.fail("Git fixture command failed", pytrace=False)
        return result.stdout.strip()

    run("init")
    run("config", "user.email", "qa@example.invalid")
    run("config", "user.name", "QA fixture")
    return run
