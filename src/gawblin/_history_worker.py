"""One contained, all-ref filter-repo run with literal pipe-fed values."""

import base64
import json
import os
import re
import subprocess
import sys
from importlib import import_module, metadata
from pathlib import Path

# Isolated mode excludes the project's script directory. This is the absolute
# package directory selected by the parent, independent of the repository.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gawblin._history_git import (
    FILTER_VERSION,
    MARKER,
    MAX_PAYLOAD,
    HistoryError,
    RepoState,
    git,
    git_environment,
    git_executable,
    metadata_file,
    repository_state,
)

_CHUNK_SIZE = 65536


class _GitOnly:
    """Keep dependency invocations on the selected Git executable."""

    def __init__(self, delegate) -> None:
        self._delegate = delegate
        self._executable = git_executable()

    def _run(self, method, args, kwargs):
        if not isinstance(args, list) or not args or args[0] not in ("git", b"git") \
                or kwargs.get("shell"):
            raise HistoryError("Unsupported filter-repo subprocess command")
        return method([self._executable, *args[1:]], **kwargs)

    def Popen(self, args, **kwargs):
        return self._run(self._delegate.Popen, args, kwargs)

    def call(self, args, **kwargs):
        return self._run(self._delegate.call, args, kwargs)

    def check_output(self, args, **kwargs):
        return self._run(self._delegate.check_output, args, kwargs)


def decode_request(payload: bytes) -> tuple[str, tuple[bytes, ...]]:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError
    data = json.loads(payload.decode("ascii"))
    if not isinstance(data, dict) or set(data) != {"version", "state", "values"} \
            or type(data["version"]) is not int or data["version"] != 1 \
            or not isinstance(data["state"], str) \
            or not re.fullmatch(r"[0-9a-f]{64}", data["state"]) \
            or not isinstance(data["values"], list):
        raise ValueError
    values = tuple(base64.b64decode(value, validate=True) for value in data["values"])
    if (not values or any(not value or value in MARKER for value in values)
            or values != tuple(sorted(set(values), key=lambda value: (-len(value), value)))):
        raise ValueError
    return data["state"], values


def _object_matches(repo: Path, values: tuple[bytes, ...], *, reachable: bool) -> bool:
    """Stream object data without materializing a raw report on disk."""
    env = git_environment()
    if reachable:
        with subprocess.Popen(
            [git_executable(), "rev-list", "--objects", "--no-object-names", "--all", "HEAD"],
            cwd=repo, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as revisions:
            assert revisions.stdout is not None
            found = _scan_objects(repo, env, ["--batch"], revisions.stdout, values)
            if revisions.wait():
                raise HistoryError("Could not verify reachable Git object data")
            return found
    return _scan_objects(
        repo, env, ["--batch-all-objects", "--batch", "--unordered"],
        subprocess.DEVNULL, values,
    )


def _scan_objects(repo: Path, env: dict[str, str], arguments, source, values) -> bool:
    matched = False
    overlap = max(map(len, values)) - 1
    with subprocess.Popen(
        [git_executable(), "cat-file", *arguments], cwd=repo, env=env, stdin=source,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as objects:
        output = objects.stdout
        assert output is not None
        try:
            for header in iter(lambda: output.readline(256), b""):
                parts = header.split()
                if len(parts) != 3 or not parts[2].isdigit():
                    raise ValueError
                remaining = int(parts[2])
                tail = b""
                while remaining:
                    block = output.read(min(remaining, _CHUNK_SIZE))
                    if not block:
                        raise ValueError
                    remaining -= len(block)
                    if not matched:
                        data = tail + block
                        matched = any(value in data for value in values)
                        tail = data[-overlap:] if overlap else b""
                if output.read(1) != b"\n":
                    raise ValueError
        except ValueError:
            objects.kill()
            raise HistoryError("Could not verify Git object data") from None
        if objects.wait():
            raise HistoryError("Could not verify Git object data")
    return matched


def _verify_rewrite(repo: Path, before: RepoState) -> bytes | None:
    try:
        after = repository_state(repo, after_rewrite=True)
    except HistoryError:
        return b"ref-state"
    expected_refs = {ref.name: ref for ref in before.refs if not ref.name.startswith("refs/replace/")}
    new_refs = {ref.name: ref for ref in after.refs}
    if (expected_refs.keys() != new_refs.keys() or before.head != after.head
            or before.config != after.config or before.identity != after.identity):
        return b"ref-identity"
    map_path = repo / ".git/filter-repo/ref-map"
    mapping = {}
    for row in metadata_file(map_path).splitlines()[1:]:
        old, new, name = row.decode("utf-8").split(" ", 2)
        if name in mapping:
            raise HistoryError("Duplicate mapping in rewritten Git references")
        mapping[name] = (old, new)
    commits = dict(
        row.decode("ascii").split()
        for row in metadata_file(repo / ".git/filter-repo/commit-map").splitlines()[1:]
    )
    for name, original in expected_refs.items():
        rewritten = new_refs[name]
        if original.target != rewritten.target:
            return b"ref-identity"
        if original.target:
            # Fast-export does not have to emit an alias as a distinct ref.
            # Its actual Git target and the target's mapping establish coverage.
            if (original.target not in expected_refs
                    or original.oid != expected_refs[original.target].oid
                    or rewritten.oid != new_refs[rewritten.target].oid):
                return b"ref-alias"
        elif (mapping.get(name) != (original.oid, rewritten.oid)
                and commits.get(original.oid) != rewritten.oid):
            return b"ref-map"
    if not before.head and commits.get(before.head_oid) != after.head_oid:
        return b"ref-head"
    return None


def _rewrite(repo: Path, expected: str, values: tuple[bytes, ...]) -> bytes:
    if metadata.version("git-filter-repo") != FILTER_VERSION:
        return b"unsupported"
    git_filter_repo = import_module("git_filter_repo")
    git_filter_repo.__dict__["subproc"] = _GitOnly(git_filter_repo.__dict__["subproc"])

    try:
        state = repository_state(repo)
    except HistoryError:
        return b"stale"
    if state.fingerprint() != expected:
        return b"stale"
    try:
        if not _object_matches(repo, values, reachable=True):
            return b"no-match"
    except HistoryError:
        return b"object-read"
    if repository_state(repo) != state:
        return b"stale"

    def replace(data: bytes) -> bytes:
        for value in values:
            data = data.replace(value, MARKER)
        return data

    def replace_blob(blob, _metadata):
        blob.data = replace(blob.data)

    def replace_message(message):
        return replace(message)

    try:
        args = git_filter_repo.FilteringOptions.parse_args([
            "--force", "--partial", "--no-fetch", "--quiet", "--replace-refs", "delete-no-add",
            "--prune-empty", "never", "--prune-degenerate", "never", "--preserve-commit-hashes",
        ])
        if args.refs != ["--all"] or not args.no_fetch or not args.partial or args.debug or args.dry_run:
            return b"unsupported"
        rewrite = git_filter_repo.RepoFilter(
            args, blob_callback=replace_blob, message_callback=replace_message,
        )
        rewrite.run()
    except (Exception, SystemExit):  # noqa: BLE001
        return b"filter"

    try:
        for ref in state.refs:
            if ref.target and not ref.name.startswith("refs/replace/"):
                git(repo, "symbolic-ref", ref.name, ref.target)
        problem = _verify_rewrite(repo, state)
        if problem:
            return problem
    except (HistoryError, ValueError):
        return b"ref-verify"
    try:
        git(repo, "reflog", "expire", "--expire=all", "--expire-unreachable=all", "--all")
        rewrite.cleanup(b".", repack=True, reset=False, run_quietly=True)
        git(repo, "fsck", "--full", "--strict", "--no-reflogs")
        if _object_matches(repo, values, reachable=False):
            return b"residue"
        problem = _verify_rewrite(repo, state)
        if problem:
            return problem
    except (HistoryError, ValueError, subprocess.SubprocessError, SystemExit):
        return b"cleanup"
    return b"complete"


def main() -> int:
    if sys.stdin.buffer.read(1) != b"\x01":
        return 2
    try:
        expected, values = decode_request(sys.stdin.buffer.read(MAX_PAYLOAD + 1))
        # The library invokes Git itself, so its children need the same settings.
        env = git_environment()
        os.environ.clear()
        os.environ.update(env)
        # Keep only the protocol result on the supervisor's response pipe.
        with os.fdopen(os.dup(sys.stdout.fileno()), "wb") as reply, open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
            try:
                result = _rewrite(Path.cwd(), expected, values)
            # Dependency diagnostics and exception details never leave the worker.
            except (Exception, SystemExit):  # noqa: BLE001
                result = b"failed"
            reply.write(result)
        return 0 if result == b"complete" else 2
    except (OSError, ValueError, TypeError, RecursionError):
        return 2


if __name__ == "__main__":
    sys.exit(main())
