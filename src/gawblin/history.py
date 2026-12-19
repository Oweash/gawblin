"""Preview, authorize, rewrite and recover supported local Git repositories."""

import base64
import hashlib
import json
import os
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from importlib import metadata, util
from pathlib import Path

from gawblin._history_git import (
    FILTER_VERSION,
    MARKER,
    MAX_PAYLOAD,
    HistoryError,
    Ref,
    RepoState,
    check_object_store,
    check_tree,
    directory,
    git,
    head_at,
    metadata_file,
    pack_history,
    refs_at,
    repository_state,
    valid_oid,
    valid_ref,
    validate_config,
)
from gawblin._worker import WorkerError, run_worker
from gawblin.parser import Finding
from gawblin.redact import MetadataFilter, mask_secret

CONFIRM_HISTORY = "REWRITE HISTORY"
_WORKER = Path(__file__).with_name("_history_worker.py").resolve()
_MANIFEST = "gawblin-recovery.json"
_ORIGINAL_CONFIG = "gawblin-original-config"
_WORKER_FAILURES = {
    b"stale": "Repository changed after history preview",
    b"no-match": "None of the replacements occur in reachable Git objects",
    b"object-read": "Reachable Git object data could not be verified",
    b"unsupported": "The installed history worker configuration is unsupported",
    b"filter": "Git history filtering failed",
    b"ref-verify": "Rewritten Git references could not be verified",
    b"ref-state": "Rewritten Git worktree state could not be verified",
    b"ref-identity": "Rewritten Git references or configuration differ from the preview",
    b"ref-alias": "A rewritten symbolic Git reference could not be verified",
    b"ref-map": "A rewritten Git reference could not be mapped to its original object",
    b"ref-head": "Rewritten detached Git HEAD could not be verified",
    b"cleanup": "Rewritten Git history could not be cleaned and verified",
    b"residue": "A replacement value remains in the rewritten Git object database",
}


@dataclass(frozen=True)
class PreviewFinding:
    file: str
    line: int | None
    commit: str
    masked_value: str


@dataclass(frozen=True)
class Preview:
    findings: tuple[PreviewFinding, ...]
    value_count: int
    ref_count: int
    _state: RepoState = field(repr=False)


class RewriteError(HistoryError):
    """A rewrite stopped after its independent backup was verified."""

    def __init__(self, reason: str, backup: Path) -> None:
        super().__init__(reason)
        self.backup = backup


def snapshot_history(repo_path: str | Path) -> RepoState:
    """Record a clean repository state before scanning it for a rewrite."""
    return repository_state(Path(repo_path).absolute())


def _target_values(findings: Sequence[Finding]) -> tuple[bytes, ...]:
    try:
        values = {item.secret.encode("utf-8") for item in findings if item.secret}
    except UnicodeError:
        raise HistoryError("A history replacement could not be encoded") from None
    if not values:
        raise HistoryError("History rewrite requires actionable findings")
    if any(value in MARKER for value in values):
        raise HistoryError("A history replacement conflicts with the removal marker")
    if sum((len(value) * 4 // 3) + 5 for value in values) > MAX_PAYLOAD - 256:
        raise HistoryError("History replacements exceed the supported input size")
    return tuple(sorted(values, key=lambda value: (-len(value), value)))


def _preview(
    repo: Path, findings: Sequence[Finding], values: tuple[bytes, ...],
    expected: RepoState | None,
) -> Preview:
    state = repository_state(repo)
    if expected is not None and state != expected:
        raise HistoryError("Repository changed after it was inspected")
    sanitizer = MetadataFilter(item.secret for item in findings if item.secret).text
    if not sanitizer(str(repo)) or any(value in state.config for value in values) or any(
        not sanitizer(ref.name) or (ref.target and not sanitizer(ref.target))
        for ref in state.refs
    ):
        raise HistoryError("A history replacement matches protected repository metadata")
    safe_findings = tuple(
        PreviewFinding(
            sanitizer(item.file),
            item.start_line if sanitizer(str(item.start_line)) else None,
            sanitizer(item.commit),
            sanitizer(mask_secret(item.secret or "")),
        )
        for item in findings if item.secret
    )
    return Preview(safe_findings, len(values), len(state.refs), state)


def preview_history(repo_path: str | Path, findings: Sequence[Finding]) -> Preview:
    """Return read-only, sanitized findings and an identity for the inspected state."""
    return _preview(Path(repo_path).absolute(), findings, _target_values(findings), None)


def _require_filter() -> None:
    try:
        if (metadata.version("git-filter-repo") == FILTER_VERSION
                and util.find_spec("git_filter_repo") is not None):
            return
    except (ImportError, ValueError):
        pass
    raise HistoryError(f"Install git-filter-repo {FILTER_VERSION} in the active Python environment")


def _set_head(repo: Path, head: str, head_oid: str) -> None:
    if head:
        git(repo, "symbolic-ref", "HEAD", head)
    else:
        git(repo, "update-ref", "--no-deref", "HEAD", head_oid)


def _set_symbolic_refs(repo: Path, refs: tuple[Ref, ...]) -> None:
    for ref in refs:
        if ref.target:
            git(repo, "symbolic-ref", ref.name, ref.target)


def _populate_mirror(
    source: Path, mirror: Path, head: str, head_oid: str, refs: tuple[Ref, ...],
) -> None:
    git(mirror, "init", "--bare", "--template=", "--object-format=sha1")
    pack_history(source, mirror)
    updates = "".join(f"create {ref.name} {ref.oid}\n" for ref in refs if not ref.target)
    git(mirror, "update-ref", "--no-deref", "--stdin", input_data=updates.encode("utf-8"))
    _set_symbolic_refs(mirror, refs)
    _set_head(mirror, head, head_oid)


def _verify_mirror(path: Path, head: str, oid: str, refs: tuple[Ref, ...]) -> None:
    directory(path)
    check_tree(path)
    check_object_store(path)
    validate_config(path)
    if (git(path, "rev-parse", "--is-bare-repository", "--show-object-format").splitlines()
            != [b"true", b"sha1"] or refs_at(path) != refs
            or head_at(path, path) != (head, oid)):
        raise HistoryError("Mirror backup identity could not be verified")
    git(path, "fsck", "--full", "--strict", "--no-reflogs")


def _source_fingerprint(path: Path) -> tuple[str, str]:
    path_digest = hashlib.sha256(os.fsencode(os.path.normcase(path))).hexdigest()
    try:
        info = path.stat()
    except OSError:
        raise HistoryError("Git directory identity could not be verified") from None
    file_id = f"{info.st_dev}:{info.st_ino}".encode("ascii")
    return path_digest, hashlib.sha256(file_id).hexdigest() if info.st_ino else ""


def _manifest(
    head: str, oid: str, refs: tuple[Ref, ...], config: bytes, source: tuple[str, str],
) -> dict:
    return {
        "version": 2,
        "head": head,
        "head_oid": oid,
        "refs": [[ref.name, ref.oid, ref.target] for ref in refs],
        "config_sha256": hashlib.sha256(config).hexdigest(),
        "source": list(source),
    }


def _new_backup(repo: Path, state: RepoState) -> Path:
    backup = repo.parent / f"{repo.name}.mirror-backup-{uuid.uuid4().hex}"
    try:
        backup.mkdir(mode=0o700)
        _populate_mirror(repo, backup, state.head, state.head_oid, state.refs)
        _verify_mirror(backup, state.head, state.head_oid, state.refs)
        manifest = _manifest(state.head, state.head_oid, state.refs, state.config,
                             _source_fingerprint(repo))
        with (backup / _ORIGINAL_CONFIG).open("xb") as config:
            config.write(state.config)
        with (backup / _MANIFEST).open("x", encoding="ascii") as record:
            json.dump(manifest, record, ensure_ascii=True)
    except HistoryError as error:
        raise HistoryError(f"Independent mirror verification failed. {error}") from None
    except OSError:
        raise HistoryError("Mirror recovery metadata could not be written") from None
    return backup


def _backup_metadata(backup: Path) -> tuple[str, str, tuple[Ref, ...], bytes, tuple[str, str]]:
    directory(backup)
    try:
        metadata_bytes = metadata_file(backup / _MANIFEST)
        data = json.loads(metadata_bytes.decode("ascii"))
        version, head, oid, rows = (data[key] for key in ("version", "head", "head_oid", "refs"))
        if (type(version) is not int or version != 2 or not isinstance(head, str)
                or (head and not valid_ref(head))
                or not isinstance(oid, str) or not valid_oid(oid)
                or not isinstance(rows, list) or not rows):
            raise ValueError
        refs = []
        for row in rows:
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError
            name, ref_oid, target = row
            if (not all(isinstance(value, str) for value in row) or not valid_ref(name)
                    or not valid_oid(ref_oid) or (target and not valid_ref(target))):
                raise ValueError
            refs.append(Ref(name, ref_oid, target))
        config = metadata_file(backup / _ORIGINAL_CONFIG)
        source = data["source"]
        if not isinstance(source, list) or len(source) != 2:
            raise ValueError
        path_digest, file_digest = source
        if not isinstance(path_digest, str) or not isinstance(file_digest, str):
            raise TypeError
        for digest in (path_digest, file_digest or path_digest):
            if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                raise ValueError
        if dict(data) != _manifest(head, oid, tuple(refs), config, (path_digest, file_digest)):
            raise ValueError
    except (HistoryError, KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        raise HistoryError("Backup recovery metadata is missing or invalid") from None
    return head, oid, tuple(refs), config, (path_digest, file_digest)


def rewrite_history(
    repo_path: str | Path,
    findings: Sequence[Finding],
    confirm: str | Callable[[Preview, Path], str],
    dry_run: bool = False,
    *,
    expected: RepoState | None = None,
) -> Preview | Path:
    """Preview without approval, or request it after verifying the recovery mirror."""
    if dry_run:
        if expected is None:
            return preview_history(repo_path, findings)
        return _preview(Path(repo_path).absolute(), findings, _target_values(findings), expected)
    if not callable(confirm):
        raise HistoryError("History rewrite requires a preview approval callback")
    repo = Path(repo_path).absolute()
    values = _target_values(findings)
    preview = _preview(repo, findings, values, expected)
    _require_filter()
    state = preview._state
    backup = _new_backup(repo, state)
    try:
        answer = confirm(preview, backup)
        if answer != CONFIRM_HISTORY:
            raise HistoryError("Confirmation must be exactly REWRITE HISTORY")
        if _backup_metadata(backup) != (
            state.head, state.head_oid, state.refs, state.config, _source_fingerprint(repo),
        ):
            raise HistoryError("Verified backup metadata changed during confirmation")
        _verify_mirror(backup, state.head, state.head_oid, state.refs)
        if repository_state(repo) != state:
            raise HistoryError("Repository changed after history preview")
        request = {
            "version": 1,
            "state": state.fingerprint(),
            "values": [base64.b64encode(value).decode("ascii") for value in values],
        }
        result = run_worker(
            [sys.executable, "-I", "-B", str(_WORKER)],
            json.dumps(request, separators=(",", ":")).encode("ascii"),
            cwd=repo, timeout=180, max_output=32,
        )
        if result.returncode == 2 and result.stdout in _WORKER_FAILURES:
            raise HistoryError(_WORKER_FAILURES[result.stdout])
        if (result.returncode, result.stdout) != (0, b"complete"):
            raise HistoryError("Local history rewrite could not be completed and verified")
    except HistoryError as error:
        raise RewriteError(str(error), backup) from None
    except (WorkerError, EOFError, KeyboardInterrupt, OSError):
        raise RewriteError("Local history rewrite did not complete", backup) from None
    return backup


def restore_history(backup_path: str | Path, destination: str | Path) -> Path:
    """Restore verified protected history and local configuration to a new worktree."""
    dest = Path(destination).absolute()
    if os.path.lexists(dest):
        raise HistoryError("Restore destination already exists")
    directory(dest.parent)
    for parent in dest.parents:
        git_metadata = parent.name.casefold() == ".git"
        bare_markers = all(os.path.lexists(parent / name) for name in ("HEAD", "objects"))
        bare_refs = any(os.path.lexists(parent / name) for name in ("refs", "packed-refs", "reftable"))
        if git_metadata or (bare_markers and bare_refs):
            raise HistoryError("Restore destination must be outside Git metadata and bare repositories")
    backup = directory(Path(backup_path))
    if backup in dest.parents:
        raise HistoryError("Restore destination must be outside the backup")
    head, oid, refs, config, source = _backup_metadata(backup)
    for parent in dest.parents:
        path_digest, file_digest = _source_fingerprint(parent)
        if path_digest == source[0] or (file_digest and file_digest == source[1]):
            raise HistoryError("Restore destination must be outside the original repository")
    _verify_mirror(backup, head, oid, refs)
    try:
        dest.mkdir(mode=0o700)
    except FileExistsError:
        raise HistoryError("Restore destination already exists") from None
    except OSError:
        raise HistoryError("Restore destination could not be created") from None
    try:
        git_dir = dest / ".git"
        git_dir.mkdir(mode=0o700)
        _populate_mirror(backup, git_dir, head, oid, refs)
        _verify_mirror(git_dir, head, oid, refs)
        (git_dir / "config").write_bytes(config)
        validate_config(dest)
        git(dest, "reset", "--quiet", "--hard", "HEAD")
        restored = repository_state(dest)
        if (restored.head, restored.head_oid, restored.refs, restored.config) != (
            head, oid, refs, config,
        ):
            raise HistoryError("Restored repository identity could not be verified")
        if git(dest, "write-tree").strip() != git(backup, "rev-parse", "HEAD^{tree}").strip():
            raise HistoryError("Restored worktree contents could not be verified")
    except (HistoryError, OSError):
        raise HistoryError("Restore did not complete; verified backup remains available") from None
    return dest
