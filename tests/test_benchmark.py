"""Tests for the benchmark generator and scorer (Task 12, M7).

Tests corpus generation and scoring logic using mocked file system
and external tools where needed.
"""

import csv
import os

import pytest

from benchmark.make_corpus import create_answer_key, generate_corpus
from benchmark.score import compute_metrics, score_all


def test_generate_corpus_creates_repos_and_answer_key(tmp_path, monkeypatch):
    """The persistent compatibility API builds each requested repository and its CSV."""
    def build(root, index):
        repo = root / f"bench-repo-{index:03d}"
        repo.mkdir()
        return repo, create_answer_key([(repo.name, "fixture.cfg", "commit", "github", "true")])

    monkeypatch.setattr("benchmark.make_corpus.build_repo", build)
    sandbox = str(tmp_path / "sandbox")
    answer_key_path = generate_corpus(str(tmp_path / "unused" / ".." / "sandbox"), num_repos=5)

    assert answer_key_path == str(tmp_path / "sandbox" / "answer_key.csv")
    assert os.path.exists(answer_key_path)
    assert os.path.isdir(sandbox)

    # Count repos created
    repos = [d for d in os.listdir(sandbox) if os.path.isdir(os.path.join(sandbox, d))]
    assert len(repos) == 5

    # Verify answer_key.csv format
    with open(answer_key_path, newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        assert len(rows) > 0
        assert set(rows[0].keys()) >= {"repo", "file", "commit", "provider", "is_real"}


def test_create_answer_key_format(tmp_path):
    """create_answer_key produces rows with required columns."""
    repo = "test-repo"
    file = "config.py"
    commit = "abc123"
    provider = "aws"
    is_real = "true"

    rows = create_answer_key([(repo, file, commit, provider, is_real)])

    assert len(rows) == 1
    assert rows[0]["repo"] == repo
    assert rows[0]["file"] == file
    assert rows[0]["commit"] == commit
    assert rows[0]["provider"] == provider
    assert rows[0]["is_real"] == is_real


def test_compute_metrics_perfect_score():
    """compute_metrics with perfect detection returns 1.0 precision/recall."""
    tool_results = [
        {"repo": "r1", "file": "f1", "provider": "aws", "secret_masked": "AKIA****"},
    ]
    answer_key = [
        {"repo": "r1", "file": "f1", "provider": "aws", "is_real": "true"},
    ]

    metrics = compute_metrics(tool_results, answer_key)
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0


def test_compute_metrics_no_detections():
    """compute_metrics with no detections returns 0.0 precision/recall."""
    tool_results = []
    answer_key = [
        {"repo": "r1", "file": "f1", "provider": "aws", "is_real": "true"},
    ]

    metrics = compute_metrics(tool_results, answer_key)
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0


def test_compute_metrics_partial():
    """compute_metrics with partial detection returns correct precision/recall."""
    tool_results = [
        {"repo": "r1", "file": "f1", "provider": "aws"},
        {"repo": "r1", "file": "f2", "provider": "github"},  # false positive
    ]
    answer_key = [
        {"repo": "r1", "file": "f1", "provider": "aws", "is_real": "true"},
        {"repo": "r1", "file": "f3", "provider": "stripe", "is_real": "true"},  # missed
    ]

    metrics = compute_metrics(tool_results, answer_key)
    # precision = 1/2 = 0.5 (1 true positive out of 2 detections)
    # recall = 1/2 = 0.5 (1 true positive out of 2 real secrets)
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5


def test_score_all_requires_corpus(tmp_path):
    """score_all raises FileNotFoundError if corpus dir doesn't exist."""
    with pytest.raises(FileNotFoundError):
        score_all(str(tmp_path / "nonexistent"), str(tmp_path / "key.csv"))


def test_score_all_requires_answer_key(tmp_path):
    """score_all raises FileNotFoundError if answer key doesn't exist."""
    corpus_dir = str(tmp_path / "corpus")
    os.makedirs(corpus_dir)
    with pytest.raises(FileNotFoundError):
        score_all(corpus_dir, str(tmp_path / "nonexistent.csv"))


def test_score_all_accepts_original_fixture_identity(tmp_path, monkeypatch):
    import json

    from benchmark import score
    from benchmark.make_corpus import write_answer_key

    repo = tmp_path / "bench-repo-001"
    (repo / ".git").mkdir(parents=True)
    config = repo / ".git/config"
    core = "[core]\nrepositoryformatversion = 0\nbare = false\nprecomposeunicode = true\n"
    original_config = core + "[user]\nname = Benchmark\nemail = benchmark@example.invalid\n"
    config.write_text(original_config, encoding="ascii")
    key = tmp_path / "answer_key.csv"
    commit = "a" * 40
    write_answer_key(str(key), create_answer_key([(repo.name, "config-1.py", commit, "github_pat", "true")]))
    report = {"file": "config-1.py", "line": 1, "commit": commit, "provider": "github"}
    payloads = {
        "gawblin": (1, {"findings": [report]}),
        "gitleaks": (10, [{"File": "config-1.py", "StartLine": 1,
                           "Commit": commit, "RuleID": "github-fine-grained-pat"}]),
    }

    def child(tool, work, target):
        assert work == tmp_path / "LAB" and target == str(repo)
        status, payload = payloads[tool]
        return score.WorkerResult(status, json.dumps(payload).encode())

    monkeypatch.setattr(score, "_child", child)
    monkeypatch.setattr(score, "fixture_git", lambda repo, action, arg, lab: commit if action == "rev-parse" else "")
    result = score_all(str(tmp_path), str(key))
    assert result["total_repos"] == result["total_real_secrets"] == 1
    assert result["tools"]["gawblin"]["f1"] == result["tools"]["gitleaks"]["f1"] == 1.0
    assert result["tools"]["trufflehog"] is None
    assert result["times_seconds"]["trufflehog"] == 0.0
    assert result["trufflehog_status"] == "blocked on persistent corpora"
    assert not (tmp_path / "LAB").exists()

    with pytest.raises(score.BenchmarkError, match="Git configuration"):
        score._verify_fixture_repo(repo)
    for addition in ("signingKey = fixture\n", "[include]\npath = fixture\n"):
        config.write_text(original_config + addition, encoding="ascii")
        with pytest.raises(score.BenchmarkError, match="Git configuration"):
            score_all(str(tmp_path), str(key))
    config.write_text(core, encoding="ascii")
    score._verify_fixture_repo(repo)


def test_corpus_includes_placeholder_strings(tmp_path, require_tool):
    """Corpus includes placeholder strings (example/placeholder) that should NOT be flagged."""
    require_tool("git")
    sandbox = str(tmp_path / "sandbox")
    answer_key_path = generate_corpus(sandbox, num_repos=1)

    with open(answer_key_path, newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    # Placeholder rows should have is_real="false"
    placeholder_rows = [r for r in rows if r["is_real"] == "false"]
    assert len(placeholder_rows) > 0

    # Real secret rows should have is_real="true"
    real_rows = [r for r in rows if r["is_real"] == "true"]
    assert len(real_rows) > 0

def test_duplicate_detections_count_once():
    row = {"repo": "r1", "file": "nested/fixture.txt", "provider": "github"}
    metrics = compute_metrics([row, {**row, "file": r"nested\fixture.txt"}],
                              [{**row, "is_real": "true"}])
    assert metrics["true_positives"] == 1
    assert metrics["false_positives"] == metrics["false_negatives"] == 0
    assert metrics["recall"] == metrics["f1"] == 1.0


def test_report_schemas_and_locations():
    import json

    from benchmark.score import BenchmarkError, parse_gawblin, parse_gitleaks

    commit = "a" * 40
    leak = [{"File": r"nested\fixture.txt", "StartLine": 2, "Commit": commit,
             "RuleID": "github-pat", "Secret": "private output marker"}]
    gawblin = {"findings": [{"file": "nested/fixture.txt", "line": 2,
                            "commit": commit, "provider": "github"}]}
    def encode(report):
        return json.dumps(report).encode()
    assert parse_gitleaks(encode(leak), 10, "r1") == parse_gawblin(encode(gawblin), 1, "r1")
    for parse, payload, status in ((parse_gitleaks, gawblin, 10), (parse_gawblin, leak, 1),
                                   (parse_gitleaks, leak, 1)):
        with pytest.raises(BenchmarkError, match="report"):
            parse(encode(payload), status, "r1")
    assert parse_gitleaks(b"[]", 0, "r1") == []
    for filepath in ("../outside", "C:/outside", "/absolute", r"dir\..\outside"):
        with pytest.raises(BenchmarkError, match="report"):
            parse_gitleaks(encode([{**leak[0], "File": filepath}]), 10, "r1")


def test_sequential_budget_declines_before_allocation(tmp_path, monkeypatch):
    from benchmark import score

    root = tmp_path / "declined"
    monkeypatch.setattr(score, "build_repo", lambda *args: pytest.fail("unexpected repo creation"))
    outcome = score.run_sequential(root, [1], budget_bytes=1, reserve_bytes=0)
    assert outcome["cases"][0]["status"] == "budget-denied"
    assert outcome["cases"][0]["tools"] == {}
    assert not root.exists()


def test_sequential_uses_checked_normalized_root(tmp_path, monkeypatch):
    from benchmark import score

    root = tmp_path / "benchmark"

    def run_case(directory, size, optional):
        assert directory == root and directory.is_dir()
        return {"status": "measured"}

    monkeypatch.setattr(score, "_run_case", run_case)
    outcome = score.run_sequential(tmp_path / "unused" / ".." / root.name, [1], reserve_bytes=0)
    assert outcome["cases"][0]["status"] == "measured"
    assert not root.exists()


def test_unavailable_optional_and_only_one_repo_at_a_time(tmp_path, monkeypatch):
    from benchmark import score

    root = tmp_path / "sequential"
    events = []

    def build(lab, index):
        assert len(list(root.iterdir())) == 1
        assert list(lab.iterdir()) == []
        repo = lab / "repo"
        repo.mkdir()
        events.append(("build", index))
        return repo, []

    def scan(tool, repo, rows):
        assert len(list(root.iterdir())) == 1
        assert repo.is_dir()
        events.append((tool, None))
        return []

    monkeypatch.setattr(score, "build_repo", build)
    monkeypatch.setattr(score, "scan", scan)
    monkeypatch.setattr(score.shutil, "which", lambda _: None)
    result = score.run_sequential(root, [1, 2], include_trufflehog=True, reserve_bytes=0)
    assert events == [
        event for size in (1, 2) for _ in range(6) for index in range(size)
        for event in (("build", index), ("gawblin", None), ("gitleaks", None))
    ]
    assert not root.exists()
    for case in result["cases"]:
        reports = case["tools"]
        assert reports["trufflehog"]["status"] == "blocked"
        assert reports["trufflehog"]["metrics"] is None
        assert reports["trufflehog"]["samples_ns"] == []
        assert len(reports["gawblin"]["samples_ns"]) == 5
        assert len(case["workload_ns"]["samples_ns"]) == 5


def test_history_fixture_is_deleted_at_head(tmp_path, require_tool):
    import subprocess

    from benchmark.make_corpus import build_repo
    from benchmark.score import _owned_lab

    git = require_tool("git")
    with _owned_lab(tmp_path) as fixture:
        repo, rows = build_repo(fixture, 0)
        current, history = [row for row in rows if row["is_real"] == "true"]
        assert (repo / current["file"]).is_file()
        assert not (repo / history["file"]).exists()
        proc = subprocess.run([git, "cat-file", "-e", f"{history['commit']}:{history['file']}"],
                              cwd=repo, capture_output=True, timeout=10, check=False)
        assert proc.returncode == 0
    assert not fixture.exists()


def test_sequential_metrics_match_commit_and_line():
    row = {"repo": "r1", "file": "nested/fixture.cfg", "provider": "github",
           "line": 2, "commit": "a" * 40}
    truth = [{**row, "is_real": "true"}, {**row, "is_real": "true", "commit": "b" * 40}]
    matches = [row, {**row, "file": r"nested\fixture.cfg"}, {**row, "line": 3}]
    result = compute_metrics(matches, truth, locations=True)
    assert result["true_positives"] == result["false_positives"] == result["false_negatives"] == 1
    assert result["precision"] == result["recall"] == result["f1"] == 0.5


@pytest.mark.parametrize("outcome", ["timeout", "older", "cache-option-only", "supported"])
def test_optional_capability_probe_uses_exact_flags(tmp_path, monkeypatch, outcome):
    from benchmark import score

    executable = tmp_path / "optional-double"
    executable.touch()
    calls = []
    monkeypatch.setattr(score.shutil, "which", lambda _: str(executable))
    monkeypatch.setattr(score.sys, "platform", "linux")

    def child(action, work, target, *args, timeout):
        assert action == "trufflehog"
        assert work == tmp_path
        assert target == str(executable.resolve())
        assert "--no-update" in args
        calls.append(args)
        if outcome == "timeout":
            raise score.BenchmarkError("bounded benchmark tool failed")
        if "--version" in args:
            version = b"trufflehog 3.0.0" if outcome == "older" else b"trufflehog 3.100.1"
            return score.WorkerResult(0, version)
        flags = b" ".join(score._OPTIONAL_FLAGS)
        if outcome == "cache-option-only":
            flags = flags.replace(b"--no-verification", b"--no-verification-cache")
        return score.WorkerResult(0, flags)

    monkeypatch.setattr(score, "_child", child)
    found, reason = score._optional_executable(tmp_path)
    assert len(calls) == (1 if outcome in ("timeout", "older") else 2)
    assert found == (executable.resolve() if outcome == "supported" else None)
    assert bool(reason) == (outcome != "supported")


def test_optional_report_excludes_raw_data():
    import json

    from benchmark import score

    assert score.parse_trufflehog(b"", 0, "r1") == []
    row = {"SourceMetadata": {"Data": {"Git": {"file": "fixture.cfg", "line": 2, "commit": "a" * 40}}},
           "DetectorName": "GitHub", "Verified": False, "Raw": "private output marker"}
    expected = {"repo": "r1", "file": "fixture.cfg", "line": 2, "commit": "a" * 40, "provider": "github"}
    assert score.parse_trufflehog(json.dumps(row).encode(), 0, "r1") == [expected]
    for payload in (b"bad private output marker", json.dumps({**row, "Verified": True}).encode()):
        with pytest.raises(score.BenchmarkError, match="report") as caught:
            score.parse_trufflehog(payload, 0, "r1")
        assert "private output marker" not in str(caught.value)


def test_fixture_failure_still_cleans_up(tmp_path, monkeypatch):
    from benchmark import score

    root = tmp_path / "cleanup"

    def fail(lab, index):
        (lab / "partial").mkdir()
        raise score.BenchmarkError("synthetic fixture Git command failed")

    monkeypatch.setattr(score, "build_repo", fail)
    with pytest.raises(score.BenchmarkError, match="fixture Git command"):
        score.run_sequential(root, [1], reserve_bytes=0)
    assert not root.exists()


def test_cleanup_failure_stops_next_fixture(tmp_path, monkeypatch):
    from benchmark import score

    root = tmp_path / "cleanup"
    root.mkdir()
    seen = []

    def build(lab, index):
        seen.append(index)
        return lab, []

    def fail(lab):
        raise OSError("private output marker")

    with monkeypatch.context() as mocks:
        mocks.setattr(score, "build_repo", build)
        mocks.setattr(score, "scan", lambda *args: [])
        mocks.setattr(score.shutil, "rmtree", fail)
        with pytest.raises(score.BenchmarkError, match="cleanup failed") as caught:
            score.run_sequential(root, [2], reserve_bytes=0)
    assert seen == [0]
    assert "private output marker" not in str(caught.value)
    assert (root / "LAB").is_dir()
    (root / "LAB").rmdir()
    root.rmdir()
