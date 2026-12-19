"""Git controls and repository identity shared by history and its worker."""

import hashlib
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

FILTER_VERSION = "2.47.0"
MAX_PAYLOAD = 1024 * 1024
MARKER = b"***REMOVED***"
GIT_TIMEOUT = 120
_OID = re.compile(rb"[0-9a-f]{40}")
_SETTINGS = {
    "core.hooksPath": os.devnull,
    "core.fsmonitor": "false",
    "core.commitGraph": "false",
    "maintenance.auto": "false",
    "gc.auto": "0",
    "gc.pruneExpire": "now",
    "gc.cruftPacks": "false",
    "submodule.recurse": "false",
    "fetch.writeCommitGraph": "false",
    "protocol.allow": "never",
}


class HistoryError(RuntimeError):
    """A history operation stopped with a safe diagnostic."""


def git_environment() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_CONFIG_COUNT": str(len(_SETTINGS)),
    })
    for index, (key, value) in enumerate(_SETTINGS.items()):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return env


def git_executable() -> str:
    executable = "git.exe" if os.name == "nt" else "git"
    for entry in os.get_exec_path():
        folder = Path(entry)
        candidate = folder / executable
        if folder.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise HistoryError("Git executable could not be located")


def git(repo: Path, *args: str, input_data: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            [git_executable(), *args], cwd=repo, env=git_environment(),
            stdin=subprocess.DEVNULL if input_data is None else None, input=input_data,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=False, timeout=GIT_TIMEOUT,
        )
        if result.returncode == 0:
            return result.stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise HistoryError("Local Git operation failed")


def pack_history(source: Path, mirror: Path) -> None:
    """Transfer referenced objects over a pipe directly to an independent pack."""
    exe = git_executable()
    env = git_environment()
    try:
        with subprocess.Popen(
            [exe, "pack-objects", "--all", "--revs", "--stdout"], cwd=source, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as pack:
            assert pack.stdout is not None
            try:
                result = subprocess.run(
                    [exe, "index-pack", "--stdin"], cwd=mirror, env=env,
                    stdin=pack.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=False, timeout=GIT_TIMEOUT,
                )
            finally:
                pack.stdout.close()
                if pack.poll() is None:
                    try:
                        pack.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pack.kill()
            if result.returncode == 0 and pack.wait() == 0:
                return
    except (OSError, subprocess.SubprocessError):
        pass
    raise HistoryError("Independent mirror object transfer failed")


def _safe_info(path: Path, *, directory: bool | None = None) -> os.stat_result:
    try:
        info = path.lstat()
    except OSError:
        raise HistoryError("Repository path is missing or inaccessible") from None
    is_dir = stat.S_ISDIR(info.st_mode)
    is_file = stat.S_ISREG(info.st_mode)
    is_reparse = getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0,
    )
    if is_reparse or not (is_dir or is_file) or (directory is not None and is_dir != directory):
        raise HistoryError("Unsupported repository path or filesystem entry")
    return info


def directory(path: Path) -> Path:
    path = path.absolute()
    if ".." in path.parts:
        raise HistoryError("Repository paths must resolve without parent traversal")
    for part in (*reversed(path.parents), path):
        _safe_info(part, directory=True)
    return path


def check_tree(path: Path) -> None:
    """Reject symlinks, reparse points and special files in Git metadata."""
    todo = [path]
    try:
        while todo:
            current = todo.pop()
            if stat.S_ISDIR(_safe_info(current).st_mode):
                todo.extend(current.iterdir())
    except OSError:
        raise HistoryError("Repository metadata could not be inspected") from None


def metadata_file(path: Path, *, limit: int = 4 * MAX_PAYLOAD) -> bytes:
    if _safe_info(path, directory=False).st_size > limit:
        raise HistoryError("Repository metadata exceeds the supported size")
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
        if len(data) <= limit:
            return data
    except OSError:
        pass
    raise HistoryError("Repository metadata could not be read")


@dataclass(frozen=True)
class Ref:
    name: str = field(repr=False)
    oid: str
    target: str = field(repr=False)


@dataclass(frozen=True)
class RepoState:
    head: str = field(repr=False)
    head_oid: str
    refs: tuple[Ref, ...] = field(repr=False)
    config: bytes = field(repr=False)
    identity: tuple[tuple[int, int], ...]
    index_digest: str = field(repr=False)

    def fingerprint(self) -> str:
        data = repr((self.head, self.head_oid, self.config, self.identity, self.index_digest,
                     tuple((ref.name, ref.oid, ref.target) for ref in self.refs)))
        return hashlib.sha256(data.encode("utf-8")).hexdigest()


def refs_at(repo: Path) -> tuple[Ref, ...]:
    raw = git(repo, "for-each-ref", "--sort=refname", "--format=%(refname)%00%(objectname)%00%(symref)")
    refs = []
    try:
        for line in raw.split(b"\n"):
            if not line:
                continue
            name, oid, target = line.decode("utf-8").split("\0")
            if not valid_ref(name) or (target and not valid_ref(target)) or not valid_oid(oid):
                raise ValueError
            refs.append(Ref(name, oid, target))
    except (ValueError, UnicodeError):
        raise HistoryError("Unsupported Git references") from None
    return tuple(refs)


def valid_oid(oid: str) -> bool:
    return bool(_OID.fullmatch(oid.encode("ascii", errors="replace")))


def valid_ref(name: str) -> bool:
    return (
        name.startswith("refs/") and name.isprintable() and ".." not in name
        and "@{" not in name and not name.endswith(".")
        and not any(c in name for c in " ~^:?*[\\")
        and all(part and not part.startswith(".") and not part.endswith(".lock")
                for part in name.split("/"))
    )


def head_at(repo: Path, git_dir: Path) -> tuple[str, str]:
    try:
        line = metadata_file(git_dir / "HEAD", limit=4096).decode("utf-8").strip()
        oid = git(repo, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    except UnicodeError:
        raise HistoryError("Unsupported Git HEAD") from None
    ref = ""
    if line.startswith("ref: ") and valid_ref(line[5:]):
        ref = line[5:]
    elif line != oid:
        raise HistoryError("Unsupported Git HEAD")
    if not valid_oid(oid):
        raise HistoryError("Unsupported Git HEAD")
    return ref, oid


def validate_config(repo: Path) -> None:
    keys = git(repo, "config", "--local", "--no-includes", "--null", "--name-only", "--list")
    for key in keys.lower().split(b"\0"):
        if key.startswith((b"include.", b"includeif.", b"filter.", b"extensions.")) \
                or key in {
                    b"core.worktree", b"core.sparsecheckout", b"core.splitindex",
                    b"core.alternaterefscommand", b"core.alternaterefsprefixes",
                    b"gc.recentobjectshook", b"gc.worktreepruneexpire",
                    b"repack.filter", b"repack.filterto",
                    b"uploadpack.packobjectshook", b"core.attributesfile",
                } or key.endswith((b".promisor", b".partialclonefilter")):
            raise HistoryError("Repository uses unsupported Git configuration")


def check_object_store(git_dir: Path) -> None:
    objects = git_dir / "objects"
    _safe_info(objects, directory=True)
    blocked = ("info/alternates", "info/http-alternates")
    if (any(os.path.lexists(objects / name) for name in blocked)
            or any((objects / "pack").glob("*.promisor"))
            or any((objects / "pack").glob("*.keep"))):
        raise HistoryError("Repository uses alternate, promised, or protected Git objects")


def repository_state(repo: Path, *, after_rewrite: bool = False) -> RepoState:
    directory(repo)
    git_dir = repo / ".git"
    _safe_info(git_dir, directory=True)
    check_tree(git_dir)
    check_object_store(git_dir)
    blocked = (
        "commondir", "gitdir", "worktrees", "shallow", "info/grafts", "modules",
        "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_LOG",
        "rebase-apply", "rebase-merge", "sequencer", "index.lock", "packed-refs.lock",
        "config.lock", "HEAD.lock",
    )
    if any(os.path.lexists(git_dir / name) for name in blocked):
        raise HistoryError("Unsupported repository layout or Git operation in progress")
    if not after_rewrite and os.path.lexists(git_dir / "filter-repo"):
        raise HistoryError("Repository already has filter-repo metadata")
    if os.path.lexists(git_dir / "logs/refs/stash"):
        raise HistoryError("Repository has a stash; preserve it in branches and clear it first")
    config = metadata_file(git_dir / "config")
    validate_config(repo)
    if (git(repo, "rev-parse", "--is-inside-work-tree", "--show-object-format").splitlines()
            != [b"true", b"sha1"]):
        raise HistoryError("Expected a standalone SHA-1 Git worktree")
    index = repo / ".git/index"
    # Include ignored files as they are worktree-only data a checkout can overwrite.
    status = git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all",
                 "--ignored=matching", "--ignore-submodules=none")
    if status:
        raise HistoryError("Working tree must be clean, including ignored and untracked files")
    if any(entry.startswith(b"160000 ") for entry in git(repo, "ls-files", "--stage", "-z").split(b"\0")):
        raise HistoryError("Repository uses unsupported submodules")
    flags = git(repo, "ls-files", "-v", "-z").split(b"\0")
    if any(entry and (entry[:1] == b"S" or entry[:1].islower()) for entry in flags):
        raise HistoryError("Repository uses skipped or assumed-unchanged index entries")
    refs = refs_at(repo)
    if any(ref.name == "refs/stash" for ref in refs):
        raise HistoryError("Repository has a stash; preserve it in branches and clear it first")
    head, head_oid = head_at(repo, git_dir)
    if head and not any(ref.name == head and ref.oid == head_oid for ref in refs):
        raise HistoryError("Attached Git HEAD could not be verified")
    identity = tuple(
        (info.st_dev, info.st_ino)
        for path in (repo, git_dir, git_dir / "objects")
        for info in (_safe_info(path, directory=True),)
    )
    digest = hashlib.sha256()
    try:
        with index.open("rb") as source:
            for chunk in iter(lambda: source.read(65536), b""):
                digest.update(chunk)
    except OSError:
        raise HistoryError("Git index could not be read") from None
    return RepoState(head, head_oid, refs, config, identity, digest.hexdigest())
