"""Build deterministic, runtime-only synthetic Git benchmark fixtures."""

import base64
import csv
import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

FIELDS = ("repo", "file", "commit", "provider", "is_real")
MAX_REPOS = 32


class BenchmarkError(RuntimeError):
    """A benchmark failure with a fixed, report-safe message."""


def checked_directory(path: Path) -> Path:
    """Validate an existing directory and all its ancestors without following links."""
    path = Path(os.path.abspath(path))
    for folder in (*reversed(path.parents), path):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise BenchmarkError("unsafe benchmark directory")
    return path


def child_environment(lab: Path) -> dict[str, str]:
    env = {
        name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "WINDIR")
        if name in os.environ
    }
    env.update({
        "HOME": str(lab), "USERPROFILE": str(lab),
        "XDG_CONFIG_HOME": str(lab), "XDG_CACHE_HOME": str(lab),
        "XDG_DATA_HOME": str(lab), "APPDATA": str(lab), "LOCALAPPDATA": str(lab),
        "TMP": str(lab), "TEMP": str(lab), "TMPDIR": str(lab),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "file", "GIT_TERMINAL_PROMPT": "0",
        "GIT_CEILING_DIRECTORIES": str(lab),
        "GIT_AUTHOR_NAME": "Benchmark", "GIT_COMMITTER_NAME": "Benchmark",
        "GIT_AUTHOR_EMAIL": "benchmark@example.invalid",
        "GIT_COMMITTER_EMAIL": "benchmark@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    })
    return env


def fixture_git(repo: Path, *args: str, lab: Path | None = None) -> str:
    executable = shutil.which("git")
    if not executable:
        raise BenchmarkError("Git dependency unavailable")
    try:
        result = subprocess.run(
            [str(Path(executable).resolve(strict=True)), *args], cwd=repo,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=10, check=False, env=child_environment(lab or repo.parent),
        )
        if result.returncode == 0:
            return result.stdout.decode("ascii").strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise BenchmarkError("synthetic fixture Git command failed")


def _commit(repo: Path, filename: str, message: str) -> str:
    fixture_git(repo, "add", "--", filename)
    fixture_git(repo, "commit", "-qm", message)
    return fixture_git(repo, "rev-parse", "HEAD")


def build_repo(lab: Path, index: int) -> tuple[Path, list[dict]]:
    """Create an owned fixture with current, removed and placeholder locations."""
    lab = checked_directory(lab)
    repo = lab / f"bench-repo-{index:03d}"
    repo.mkdir()
    fixture_git(repo, "init", "--quiet", "--initial-branch=main", "--template=")
    flavors = (("github", "ghp_", 36), ("aws", "AKIA", 16),
               ("stripe", "sk_live_", 32), ("slack", "xoxb-1000000000-", 24))
    rows = []
    for name in ("current.cfg", "removed.cfg"):
        provider, prefix, length = flavors[index % len(flavors)]
        digest_bytes = hashlib.sha256(f"gawblin-bench/{index}/{name}".encode("ascii")).digest()
        digest = digest_bytes.hex()
        if provider == "aws":
            # Access key IDs use a base32 alphabet; hex contains invalid 0/1/8/9.
            digest = base64.b32encode(digest_bytes).decode("ascii")
        value = prefix + digest[:length]
        (repo / name).write_bytes(f"# synthetic benchmark fixture\nvalue = \"{value}\"\n".encode("ascii"))
        commit = _commit(repo, name, f"Add {name}")
        rows.append({"repo": repo.name, "file": name, "commit": commit, "provider": provider,
                     "is_real": "true", "line": 2})
    (repo / "removed.cfg").unlink()
    _commit(repo, "removed.cfg", "Remove historical fixture")
    (repo / "placeholder.cfg").write_bytes(b'# synthetic benchmark fixture\nvalue = "example-placeholder"\n')
    commit = _commit(repo, "placeholder.cfg", "Add placeholder control")
    rows.append({"repo": repo.name, "file": "placeholder.cfg", "commit": commit,
                 "provider": rows[0]["provider"], "is_real": "false", "line": 2})
    return repo, rows


def create_answer_key(rows: list[tuple[str, str, str, str, str]]) -> list[dict]:
    """Create legacy CSV rows with the original five columns."""
    return [dict(zip(FIELDS, row)) for row in rows]


def write_answer_key(answer_key_path: str, rows: list[dict]) -> None:
    with open(answer_key_path, "x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def generate_corpus(sandbox_dir: str, num_repos: int = 10) -> str:
    """Generate a bounded persistent synthetic corpus in an empty caller-owned directory."""
    if not 1 <= num_repos <= MAX_REPOS:
        raise BenchmarkError("invalid benchmark repository count")
    root = Path(os.path.abspath(sandbox_dir))
    checked_directory(root.parent)
    root.mkdir(exist_ok=True)
    root = checked_directory(root)
    if any(root.iterdir()):
        raise BenchmarkError("benchmark corpus directory must be empty")

    rows = []
    for index in range(num_repos):
        _, locations = build_repo(root, index)
        rows.extend(locations)
    answer_key = str(root / "answer_key.csv")
    write_answer_key(answer_key, rows)
    return answer_key
