"""Compare location-level detections on bounded local synthetic Git fixtures."""

import argparse
import configparser
import csv
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from typing import Any

from benchmark.make_corpus import (
    MAX_REPOS,
    BenchmarkError,
    build_repo,
    checked_directory,
    fixture_git,
)
from gawblin._worker import WorkerError, WorkerResult, run_worker
from gawblin.parser import MAX_REPORT_BYTES

_CHILD = Path(__file__).with_name("_scan_child.py").resolve()
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_REPO = re.compile(r"bench-repo-[0-9]{3}")
_LABELS = {
    "gawblin": "Gawblin CLI", "gitleaks": "Gitleaks through the common bounded wrapper",
    "trufflehog": "TruffleHog with verification disabled",
}
_PROVIDERS = {
    "github": "github", "github-pat": "github", "github-fine-grained-pat": "github",
    "github_pat": "github", "githubtoken": "github",
    "aws": "aws", "aws-access-token": "aws",
    "stripe": "stripe", "stripe-access-token": "stripe", "stripe_sk": "stripe", "stripe_rk": "stripe",
    "slack": "slack", "slack-bot-token": "slack", "slack-legacy-bot-token": "slack",
    "slacktoken": "slack", "slack_xoxb": "slack",
}
_TRUFFLEHOG_VERSION = b"trufflehog 3.100.1"
_OPTIONAL_FLAGS = (b"--no-update", b"--no-verification", b"--fail-on-scan-errors",
                   b"--trust-local-git-config", b"--json")
_ESTIMATED_REPO_BYTES = 1024 * 1024
_DEFAULT_BUDGET = 16 * _ESTIMATED_REPO_BYTES
_DEFAULT_RESERVE = 64 * _ESTIMATED_REPO_BYTES
_REPETITIONS = 5


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise BenchmarkError("invalid benchmark report location")
    value = value.replace("\\", "/")
    parts = value.split("/")
    if value.startswith("/") or ":" in value or ".." in parts or any(ord(c) < 32 for c in value):
        raise BenchmarkError("invalid benchmark report location")
    normalized = "/".join(part for part in parts if part not in ("", "."))
    if not normalized:
        raise BenchmarkError("invalid benchmark report location")
    return normalized


def _provider(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise BenchmarkError("invalid benchmark report provider")
    return _PROVIDERS.get(value.lower(), "unknown")


def _finding(repo: str, file: Any, line: Any, commit: Any, provider: Any) -> dict:
    if type(line) is not int or not 1 <= line <= 2**31 - 1:
        raise BenchmarkError("invalid benchmark report location")
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise BenchmarkError("invalid benchmark report location")
    return {"repo": repo, "file": _path(file), "line": line, "commit": commit, "provider": _provider(provider)}


def _decode(payload: bytes) -> Any:
    try:
        return json.loads(payload)
    except (ValueError, RecursionError):
        pass
    raise BenchmarkError("invalid benchmark report JSON")


def _location_rows(data: Any, status: int, findings_status: int, repo: str,
                   fields: tuple[str, str, str, str]) -> list[dict]:
    if (
        not isinstance(data, list)
        or status != (findings_status if data else 0)
        or any(not isinstance(entry, dict) for entry in data)
    ):
        raise BenchmarkError("invalid benchmark report schema or status")
    return [_finding(repo, *(entry.get(field) for field in fields)) for entry in data]


def parse_gitleaks(payload: bytes, status: int, repo: str) -> list[dict]:
    return _location_rows(_decode(payload), status, 10, repo, ("File", "StartLine", "Commit", "RuleID"))


def parse_gawblin(payload: bytes, status: int, repo: str) -> list[dict]:
    report = _decode(payload)
    if not isinstance(report, dict):
        raise BenchmarkError("invalid Gawblin report schema")
    rows = report.get("findings")
    if report.get("schema_version") == 2:
        if not isinstance(rows, list) or any(
            not isinstance(entry, dict) or not isinstance(entry.get("location"), dict)
            or not isinstance(entry.get("provider"), dict) for entry in rows
        ):
            raise BenchmarkError("invalid Gawblin report schema")
        rows = [{**entry["location"], "provider": entry["provider"].get("id") or "unknown"} for entry in rows]
    elif report.get("schema_version", 1) != 1:
        raise BenchmarkError("unsupported Gawblin report schema")
    return _location_rows(rows, status, 1, repo, ("file", "line", "commit", "provider"))


def parse_trufflehog(payload: bytes, status: int, repo: str) -> list[dict]:
    if status != 0:
        raise BenchmarkError("optional scanner report failed")
    findings = []
    for line in payload.splitlines():
        if not line.strip():
            continue
        entry = _decode(line)
        try:
            git = entry["SourceMetadata"]["Data"]["Git"]
            if entry["Verified"] is False:
                findings.append(_finding(repo, git["file"], git["line"], git["commit"], entry["DetectorName"]))
                continue
        except (KeyError, TypeError):
            pass
        raise BenchmarkError("invalid offline optional scanner report")
    return findings


def load_answer_key(answer_key_path: str) -> list[dict]:
    with open(answer_key_path, newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def compute_metrics(tool_results: list[dict], answer_key: list[dict], *, locations: bool = False) -> dict:
    """Match unique detections by location, with the legacy CSV identity by default."""
    def identity(row: dict) -> tuple:
        base = row["repo"], _path(row["file"]), row["provider"]
        if locations:
            return (*base, row["line"], row["commit"])
        return base

    expected = {identity(row) for row in answer_key if row.get("is_real", "").lower() == "true"}
    detected = {identity(row) for row in tool_results}
    true_positives = len(detected & expected)
    precision = true_positives / len(detected) if detected else 0.0
    recall = true_positives / len(expected) if expected else 0.0
    return {
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "true_positives": true_positives, "false_positives": len(detected - expected),
        "false_negatives": len(expected - detected), "total_detections": len(detected),
        "total_real_secrets": len(expected),
    }


def _child(action: str, work: Path, target: str, *args: str, timeout: int = 150) -> WorkerResult:
    try:
        return run_worker(
            [sys.executable, "-I", "-B", str(_CHILD), action, str(work), target, *args],
            b"", cwd=work, timeout=timeout, max_output=MAX_REPORT_BYTES,
        )
    except WorkerError:
        pass
    raise BenchmarkError("bounded benchmark tool failed")


def _optional_executable(lab: Path) -> tuple[Path | None, str]:
    candidate = shutil.which("trufflehog")
    if candidate is None:
        return None, "executable unavailable"
    if sys.platform == "win32":
        return None, "offline in-place file URI handling is unverified on Windows"
    try:
        path = Path(candidate).resolve(strict=True)
        version = _child("trufflehog", lab, str(path), "--no-update", "--version", timeout=10)
        if version.returncode or version.stdout.strip() != _TRUFFLEHOG_VERSION:
            return None, "unsupported executable version"
        help_result = _child("trufflehog", lab, str(path), "git", "--no-update", "--help", timeout=10)
    except (OSError, BenchmarkError):
        return None, "offline capability probe failed"
    flags = set(re.findall(rb"(?<![\w-])--[\w-]+", help_result.stdout))
    if help_result.returncode or not set(_OPTIONAL_FLAGS) <= flags:
        return None, "required offline options unavailable"
    return path, ""


def _verify_tree(folder: Path, *, prepare_cleanup: bool = False) -> None:
    checked_directory(folder)
    for item in folder.iterdir():
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise BenchmarkError("unsafe benchmark tree entry")
        if stat.S_ISDIR(info.st_mode):
            _verify_tree(item, prepare_cleanup=prepare_cleanup)
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise BenchmarkError("unsafe benchmark tree entry")
        elif prepare_cleanup and getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_READONLY:
            # Git object files can be read-only. Windows requires clearing this bit before unlink.
            item.chmod(stat.S_IWRITE)


def _verify_fixture_repo(repo: Path, *, legacy: bool = False) -> None:
    _verify_tree(repo)
    git = repo / ".git"
    try:
        config = configparser.ConfigParser(interpolation=None)
        with (git / "config").open(encoding="ascii") as stream:
            config.read_file(stream)
        allowed = {
            "core": {"repositoryformatversion", "filemode", "bare", "logallrefupdates",
                     "ignorecase", "symlinks", "precomposeunicode"},
        }
        if legacy:
            allowed["user"] = {"name", "email"}
        if (
            config.has_section("core") and not config.defaults()
            and all(section in allowed and set(config[section]) <= allowed[section]
                    for section in config.sections())
            and all(hook.suffix == ".sample" for hook in (git / "hooks").glob("*"))
            and not (git / "objects/info/alternates").exists()
            and not (git / "objects/info/http-alternates").exists()
        ):
            return
    except (OSError, UnicodeError, configparser.Error):
        pass
    raise BenchmarkError("benchmark fixture Git configuration safety check failed")


def scan(tool: str, repo: Path, rows: list[dict], *, executable: Path | None = None,
         work: Path | None = None) -> list[dict]:
    work = work or repo.parent / "scratch"
    work.mkdir(exist_ok=True)
    checked_directory(work)
    before = (fixture_git(repo, "rev-parse", "HEAD", lab=work),
              fixture_git(repo, "status", "--porcelain", lab=work))
    if before[1] or (rows and rows[-1].get("line") and before[0] != rows[-1]["commit"]):
        raise BenchmarkError("benchmark fixture state changed")
    if tool == "trufflehog":
        _verify_fixture_repo(repo)
        result = _child(tool, work, str(executable), "git", *map(bytes.decode, _OPTIONAL_FLAGS),
                        "--", repo.as_uri())
        detections = parse_trufflehog(result.stdout, result.returncode, repo.name)
    else:
        result = _child(tool, work, str(repo))
        adapter = parse_gawblin if tool == "gawblin" else parse_gitleaks
        detections = adapter(result.stdout, result.returncode, repo.name)
    after = (fixture_git(repo, "rev-parse", "HEAD", lab=work),
             fixture_git(repo, "status", "--porcelain", lab=work))
    if before != after:
        raise BenchmarkError("benchmark fixture state changed")
    return detections


@contextmanager
def _owned_lab(root: Path) -> Iterator[Path]:
    root = checked_directory(root)
    lab = root / "LAB"
    try:
        lab.mkdir()
        identity = lab.lstat()
    except OSError:
        raise BenchmarkError("benchmark lab unavailable") from None
    try:
        yield lab
    finally:
        try:
            if not os.path.samestat(identity, lab.lstat()):
                raise BenchmarkError("benchmark lab ownership changed")
            _verify_tree(lab, prepare_cleanup=True)
            shutil.rmtree(lab)
            if os.path.lexists(lab):
                raise BenchmarkError("benchmark lab still exists")
        except (OSError, BenchmarkError):
            raise BenchmarkError("benchmark lab cleanup failed") from None


def _timings(samples: list[int]) -> dict:
    return {
        "samples_ns": samples, "min_ns": min(samples) if samples else None,
        "median_ns": median(samples) if samples else None, "max_ns": max(samples) if samples else None,
    }


def _run_case(root: Path, size: int, include_trufflehog: bool) -> dict:
    samples: dict[str, list[int]] = {tool: [] for tool in _LABELS}
    measured_metrics: dict[str, list[dict]] = {tool: [] for tool in _LABELS}
    duration_samples = []
    optional, reason = None, "disabled"
    if include_trufflehog:
        reason = "executable unavailable"
        if shutil.which("trufflehog"):
            with _owned_lab(root) as lab:
                optional, reason = _optional_executable(lab)
    enabled = ("gawblin", "gitleaks", "trufflehog") if optional else ("gawblin", "gitleaks")
    for repetition in range(_REPETITIONS + 1):
        run_start = perf_counter_ns()
        elapsed = dict.fromkeys(enabled, 0)
        observations: dict[str, list[dict]] = {tool: [] for tool in enabled}
        key = []
        for index in range(size):
            with _owned_lab(root) as lab:
                repo, rows = build_repo(lab, index)
                key.extend(rows)
                for tool in enabled:
                    start = perf_counter_ns()
                    if tool == "trufflehog":
                        found = scan(tool, repo, rows, executable=optional)
                    else:
                        found = scan(tool, repo, rows)
                    elapsed[tool] += perf_counter_ns() - start
                    observations[tool].extend(found)
        if repetition:
            duration_samples.append(perf_counter_ns() - run_start)
            for tool in enabled:
                samples[tool].append(elapsed[tool])
                measured_metrics[tool].append(compute_metrics(observations[tool], key, locations=True))

    tools = {}
    for tool, label in _LABELS.items():
        metrics = measured_metrics[tool]
        tools[tool] = {
            "label": label, "status": "measured" if metrics else "blocked", **_timings(samples[tool]),
            "metrics": metrics[0] if metrics and all(item == metrics[0] for item in metrics) else None,
            "metrics_per_repetition": metrics,
        }
        if tool not in enabled:
            tools[tool]["reason"] = reason
    return {"status": "measured", "tools": tools, "workload_ns": _timings(duration_samples)}


def run_sequential(
    root: Path, sizes: list[int], *, budget_bytes: int = _DEFAULT_BUDGET,
    reserve_bytes: int = _DEFAULT_RESERVE, include_trufflehog: bool = False,
) -> dict:
    """Run one warm-up and five timed repetitions at each requested size."""
    if not sizes or any(type(size) is not int or not 1 <= size <= MAX_REPOS for size in sizes):
        raise BenchmarkError("invalid benchmark repository count")
    if budget_bytes < 0 or reserve_bytes < 0:
        raise BenchmarkError("invalid benchmark disk bounds")
    root = Path(os.path.abspath(root))
    checked_directory(root.parent)
    if os.path.lexists(root):
        checked_directory(root)
        if any(root.iterdir()):
            raise BenchmarkError("benchmark workspace must be empty")
    result: dict[str, Any] = {
        "cases": [], "warmups_per_case": 1, "measured_repetitions_per_case": _REPETITIONS,
        "tool_timing": "sum of per-repo scan wall intervals including state checks, launch and report validation",
        "workload_timing": "wall time from fixture allocation through verified cleanup",
        "peak_process_memory": "unmeasured", "cpu_usage": "unmeasured", "peak_storage": "unmeasured",
    }
    for size in sizes:
        available = shutil.disk_usage(root.parent).free
        estimate = size * _ESTIMATED_REPO_BYTES
        case: dict[str, Any] = {
            "repositories": size, "estimated_bytes": estimate, "budget_bytes": budget_bytes,
            "reserve_bytes": reserve_bytes, "free_before_bytes": available,
        }
        if estimate > budget_bytes or estimate + reserve_bytes > available:
            case.update(status="budget-denied", tools={}, workload_ns=_timings([]))
        else:
            try:
                root.mkdir()
            except FileExistsError:
                root_created = False
            else:
                root_created = True
            try:
                case.update(_run_case(root, size, include_trufflehog))
            finally:
                if root_created and not any(root.iterdir()):
                    root.rmdir()
            case["free_after_bytes"] = shutil.disk_usage(root.parent).free
        result["cases"].append(case)
    return result


def score_all(corpus_dir: str, answer_key_path: str) -> dict[str, Any]:
    """Score verified, manifest-listed repositories using the legacy CSV identity."""
    root = checked_directory(Path(corpus_dir))
    answer_key = load_answer_key(answer_key_path)
    for row in answer_key:
        if not isinstance(row.get("repo"), str) or not _REPO.fullmatch(row["repo"]):
            raise BenchmarkError("invalid corpus manifest repository")
        row["provider"] = _provider(row["provider"])
    repos = sorted({row["repo"] for row in answer_key})
    if len(repos) > MAX_REPOS:
        raise BenchmarkError("invalid benchmark repository count")
    results: dict[str, list[dict]] = {"gawblin": [], "gitleaks": []}
    time_ns = dict.fromkeys(results, 0)
    for name in repos:
        repo = checked_directory(root / name)
        checked_directory(repo / ".git")
        _verify_fixture_repo(repo, legacy=True)
        with _owned_lab(root) as work:
            for tool, observations in results.items():
                start = perf_counter_ns()
                observations.extend(scan(tool, repo, [], work=work))
                time_ns[tool] += perf_counter_ns() - start
    return {
        "tools": {**{tool: compute_metrics(rows, answer_key) for tool, rows in results.items()},
                  "trufflehog": None},
        "times_seconds": {**{tool: ns / 1_000_000_000 for tool, ns in time_ns.items()},
                          "trufflehog": 0.0},
        "total_repos": len(repos), "total_real_secrets": sum(row["is_real"] == "true" for row in answer_key),
        "trufflehog_status": "blocked on persistent corpora",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sequential", action="store_true", required=True)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1])
    parser.add_argument("--budget-bytes", type=int, default=_DEFAULT_BUDGET)
    parser.add_argument("--reserve-bytes", type=int, default=_DEFAULT_RESERVE)
    parser.add_argument("--trufflehog", action="store_true")
    args = parser.parse_args(argv)
    try:
        outcome = run_sequential(
            args.root, args.sizes, budget_bytes=args.budget_bytes, reserve_bytes=args.reserve_bytes,
            include_trufflehog=args.trufflehog,
        )
    except BenchmarkError as error:
        print(str(error), file=sys.stderr)
        return 2
    except OSError:
        print("benchmark workspace or dependency unavailable", file=sys.stderr)
        return 2
    print(json.dumps(outcome, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
