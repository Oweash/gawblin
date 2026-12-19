"""History rewrite tests on disposable Git fixtures."""

import hashlib
from dataclasses import replace
from importlib import metadata
from types import SimpleNamespace

import pytest

from gawblin import history
from gawblin._worker import WorkerResult
from gawblin.history import (
    HistoryError,
    Preview,
    RewriteError,
    restore_history,
    rewrite_history,
)
from gawblin.parser import Finding


def _unexpected_confirmation(*args):
    pytest.fail("confirmation was requested after a rejected preflight", pytrace=False)


def test_dry_run_valid_without_confirmation(lab, monkeypatch):
    observed = object()
    monkeypatch.setattr(history, "preview_history", lambda path, findings: observed, raising=False)
    assert history.rewrite_history(
        str(lab.repo), [SimpleNamespace(secret=lab.fake_token("test_", 12))],
        "", dry_run=True,
    ) is observed


def test_empty_values_cannot_start_rewrite(lab, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("empty findings reached the Git command runner", pytrace=False)

    monkeypatch.setattr("subprocess.run", forbidden)
    with pytest.raises(HistoryError, match="actionable"):
        history.rewrite_history(str(lab.repo), [], _unexpected_confirmation)


def test_static_confirmation_cannot_start_rewrite(lab, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("static confirmation reached repository processing", pytrace=False)

    monkeypatch.setattr(history, "_preview", forbidden)
    monkeypatch.setattr(history, "_new_backup", forbidden)
    monkeypatch.setattr(history, "run_worker", forbidden)
    finding = SimpleNamespace(secret=lab.fake_token("test_", 12))
    with pytest.raises(HistoryError, match="approval callback"):
        history.rewrite_history(lab.repo, [finding], history.CONFIRM_HISTORY)
    assert not list(lab.root.glob("repo.mirror-backup-*"))


def test_restore_refuses_existing_destination(lab):
    (lab.repo / "untouched.txt").write_text("keep", encoding="ascii")
    with pytest.raises(HistoryError, match="already exists"):
        history.restore_history(lab.backup, lab.repo)
    assert (lab.repo / "untouched.txt").read_text(encoding="ascii") == "keep"


@pytest.mark.parametrize("location", ["git-metadata", "bare"])
def test_restore_refuses_nested_repository_destination(lab, location):
    enclosing = lab.repo
    if location == "bare":
        (enclosing / "HEAD").touch()
        (enclosing / "config").touch()
        (enclosing / "objects").mkdir()
        (enclosing / "refs").mkdir()
    else:
        (enclosing / ".git").mkdir()
        enclosing /= ".git"
    destination = enclosing / "unexpected-restore"
    with pytest.raises(HistoryError, match="outside Git metadata and bare repositories"):
        restore_history(lab.backup, destination)
    assert not destination.exists()


@pytest.fixture
def findings(lab, git_repo):
    token = lab.fake_token("abcd", 12)
    (lab.repo / "config.py").write_text(f'TOKEN = "{token}"\n', encoding="ascii")
    git_repo("add", "config.py")
    git_repo("commit", "-m", "Add synthetic config")
    return [
        Finding(
            rule_id="ghp-token",
            file="config.py",
            start_line=1,
            commit=git_repo("rev-parse", "HEAD"),
            fingerprint="test-fingerprint",
            secret_masked="abcd****",
            provider="github",
            in_history_only=False,
            secret=token,
        )
    ]


@pytest.mark.integration
def test_dirty_tree_refused(lab, findings):
    (lab.repo / "dirty.txt").write_text("dirty\n", encoding="ascii")
    with pytest.raises(HistoryError, match="dirty|clean"):
        rewrite_history(str(lab.repo), findings, _unexpected_confirmation)


@pytest.mark.integration
def test_static_phrases_abort(lab, findings):
    for static_phrase in ["rewrite history", "REWRITE HISTORY ", "REWRITE HISTORY!!", "yes", ""]:
        with pytest.raises(HistoryError, match="approval callback"):
            rewrite_history(str(lab.repo), findings, static_phrase)
    assert not list(lab.root.glob("repo.mirror-backup-*"))


def _snapshot(root):
    return {
        path.relative_to(root): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*") if path.is_file()
    }


@pytest.mark.integration
def test_dry_run_changes_nothing(lab, findings, git_repo):
    before = _snapshot(lab.root)
    result = rewrite_history(lab.repo, findings, "", dry_run=True)
    assert isinstance(result, Preview)
    assert (len(result.findings), result.value_count, result.ref_count) == (1, 1, 1)
    assert _snapshot(lab.root) == before


@pytest.mark.integration
def test_stash_and_previous_filter_metadata_are_refused(lab, findings):
    stash_log = lab.repo / ".git/logs/refs/stash"
    stash_log.touch()
    with pytest.raises(HistoryError, match="stash"):
        rewrite_history(lab.repo, findings, _unexpected_confirmation)
    stash_log.unlink()
    (lab.repo / ".git/filter-repo").mkdir()
    with pytest.raises(HistoryError, match="already has filter-repo metadata"):
        rewrite_history(lab.repo, findings, _unexpected_confirmation)
    assert not list(lab.root.glob("repo.mirror-backup-*"))


def _require_filter(pytestconfig):
    try:
        present = metadata.version("git-filter-repo") == history.FILTER_VERSION
    except metadata.PackageNotFoundError:
        present = False
    if not present:
        reason = "Python git-filter-repo 2.47.0 is required for history fixtures"
        if pytestconfig.getoption("--require-tools"):
            pytest.fail(reason, pytrace=False)
        pytest.skip(reason)


@pytest.mark.integration
@pytest.mark.parametrize("case", ["denied", "stale-ref", "dirty", "tampered-backup", "worker-failure"])
def test_confirmation_and_failure_keep_verified_mirror(
    lab, findings, git_repo, monkeypatch, pytestconfig, case,
):
    _require_filter(pytestconfig)
    invoked = []
    token = (findings[0].secret or "").encode("ascii")

    def worker(argv, payload, **kwargs):
        assert case == "worker-failure"
        invoked.append(True)
        assert token not in str(argv).encode()
        assert token not in str(kwargs).encode()
        assert token not in payload
        assert history.base64.b64encode(token) in payload
        return WorkerResult(returncode=2, stdout=b"test failure")

    monkeypatch.setattr(history, "run_worker", worker)
    seen_backup = []
    head = git_repo("rev-parse", "HEAD")

    def confirm(preview, backup):
        assert preview.value_count == 1
        assert backup.parent == lab.root
        assert (backup / history._MANIFEST).is_file()
        seen_backup.append(backup)
        if case == "stale-ref":
            git_repo("branch", "stale-change")
        elif case == "dirty":
            (lab.repo / "untracked.txt").write_text("local", encoding="ascii")
        elif case == "tampered-backup":
            (backup / history._MANIFEST).write_bytes(b"{}")
        return "REWRITE HISTORY " if case == "denied" else history.CONFIRM_HISTORY

    with pytest.raises(RewriteError) as stopped:
        rewrite_history(lab.repo, findings, confirm)
    assert stopped.value.backup == seen_backup[0]
    assert (stopped.value.backup / "objects").is_dir()
    assert git_repo("rev-parse", "HEAD") == head
    assert bool(invoked) == (case == "worker-failure")
    lab.require_safe_evidence(str(stopped.value))
    if case != "tampered-backup":
        if case == "denied":
            unsafe = lab.repo / ".git" / "nested-restore"
            with pytest.raises(HistoryError, match="outside Git metadata and bare repositories"):
                restore_history(stopped.value.backup, unsafe)
            assert not unsafe.exists()
            nested = lab.repo / "nested" / "new-restore"
            nested.parent.mkdir()
            with pytest.raises(HistoryError, match="outside the original repository"):
                restore_history(stopped.value.backup, nested)
            assert not nested.exists()
        restored = restore_history(stopped.value.backup, lab.root / "unchanged-restored")
        assert token in (restored / "config.py").read_bytes()


@pytest.mark.integration
def test_rewrite_and_restore_divergent_refs_binary_and_history_only(
    lab, findings, git_repo, pytestconfig,
):
    _require_filter(pytestconfig)
    token = (findings[0].secret or "").encode("ascii")
    longer = lab.fake_token(token.decode("ascii"), 10).encode("ascii")
    branch = git_repo("branch", "--show-current")
    (lab.repo / "config.py").unlink()
    git_repo("commit", "-am", "Remove the synthetic historical value")
    git_repo("branch", "parallel")
    git_repo("switch", "-c", "remote-source")
    binary = b"\0" + longer + b"\0" + token + b"\0"
    (lab.repo / "binary.data").write_bytes(binary)
    git_repo("add", "binary.data")
    git_repo("commit", "-m", "Store test binary data")
    git_repo("config", "remote.origin.url", str(lab.scratch / "unused-origin"))
    git_repo("config", "remote.origin.pushurl", str(lab.scratch / "unused-push"))
    git_repo("config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
    git_repo("config", "remote.secondary.url", str(lab.scratch / "unused-secondary"))
    git_repo("update-ref", "refs/remotes/origin/parallel", "HEAD")
    git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/parallel")
    git_repo("tag", "-a", "synthetic-tag", "-m", "Test tag")
    git_repo("switch", branch)
    git_repo("branch", "-D", "remote-source")
    git_repo("update-ref", "refs/qa/retained", "refs/remotes/origin/parallel")
    previous = history.snapshot_history(lab.repo)
    assert git_repo("rev-parse", "parallel") != git_repo("rev-parse", "refs/remotes/origin/parallel")
    def confirm(preview, backup):
        assert preview.value_count == 2
        assert backup.parent == lab.root
        assert history.snapshot_history(lab.repo) == previous
        return history.CONFIRM_HISTORY

    backup = rewrite_history(
        lab.repo,
        [findings[0], replace(findings[0], secret=longer.decode("ascii")), findings[0]],
        confirm,
    )
    assert isinstance(backup, type(lab.root))
    after = history.repository_state(lab.repo, after_rewrite=True)
    assert (after.head, after.config) == (previous.head, previous.config)
    assert tuple((ref.name, ref.target) for ref in after.refs) == tuple(
        (ref.name, ref.target) for ref in previous.refs
    )
    assert after.head_oid != previous.head_oid
    assert git_repo("rev-parse", "parallel") != git_repo("rev-parse", "refs/remotes/origin/parallel")
    transformed = git_repo("show", "refs/remotes/origin/parallel:binary.data").encode("ascii")
    assert transformed == b"\0***REMOVED***\0***REMOVED***\0"
    former_file = git_repo("show", "HEAD~1:config.py").encode("ascii")
    assert token not in former_file and b"***REMOVED***" in former_file
    restored = restore_history(backup, lab.root / "original-restored")
    recovered = history.snapshot_history(restored)
    assert (recovered.head, recovered.head_oid, recovered.refs, recovered.config) == (
        previous.head, previous.head_oid, previous.refs, previous.config,
    )
    restored_blob = history.git(restored, "show", "refs/remotes/origin/parallel:binary.data")
    assert restored_blob == binary
    assert git_repo("status", "--porcelain") == ""
