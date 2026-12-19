"""End-to-end scan coverage in one synthetic repository."""

import json
import os
import string
from contextlib import nullcontext

import pytest

from gawblin.cli import main


def _read_safe_output(capsys, lab):
    captured = capsys.readouterr()
    lab.require_safe_evidence(captured.out, captured.err)
    return captured


@pytest.mark.integration
def test_full_scan_clean_and_history_only(capsys, lab, git_repo, require_tool):
    require_tool("gitleaks")
    if os.name == "nt":
        from _qa_scan_watch import watch_writes

        observe = watch_writes
    else:
        observe = lambda _root: nullcontext()

    config = lab.repo / "config.py"
    config.write_text("ENABLED = True\n", encoding="ascii")
    git_repo("add", "config.py")
    git_repo("commit", "-m", "Add clean config")

    scan = ["scan", str(lab.repo)]
    with observe(lab.root):
        status = main([*scan, "--format", "json"])
    clean = _read_safe_output(capsys, lab)
    if status != 0:
        pytest.fail(f"clean scan returned {status}: {clean.err}", pytrace=False)
    assert not clean.err
    assert json.loads(clean.out)["findings"] == []

    # The pinned scanner's AWS rule requires a base32 alphabet.
    token = lab.fake_token("AKIA", 16, string.ascii_uppercase + "234567")
    config.write_text(f'AWS_KEY = "{token}"\n', encoding="ascii")
    git_repo("add", "config.py")
    git_repo("commit", "-m", "Add synthetic config")
    commit = git_repo("rev-parse", "HEAD")
    config.write_text("ENABLED = True\n", encoding="ascii")
    git_repo("add", "config.py")
    git_repo("commit", "-m", "Remove synthetic config")

    with observe(lab.root):
        status = main([*scan, "--format", "json"])
    result = _read_safe_output(capsys, lab)
    if status != 1:
        pytest.fail(f"history scan returned {status}: {result.err}", pytrace=False)
    assert not result.err
    findings = json.loads(result.out)["findings"]
    aws = [item for item in findings if item["provider"]["id"] == "aws"]
    assert aws
    assert aws[0]["location"]["file"] == "config.py"
    assert aws[0]["location"]["commit"] == commit
    assert aws[0]["secret_masked"] == "AKIA****"
    assert aws[0]["detection"]["confidence"] == "high"
    assert aws[0]["remediation"]["steps"]
    assert not (lab.repo / ".gawblin-report.json").exists()
    assert list(lab.scratch.iterdir()) == []
