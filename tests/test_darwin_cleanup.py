import subprocess

import pytest

from gawblin import _worker


@pytest.mark.parametrize(("rows", "expected"), [
    (b"12 12 Z\n", True),
    (b"12 12 Z\n13 12 S\n", False),
    (b"12 12 Z\n13 12 Z\n", True),
    (b"13 12 Z\n", False),
    (b"", False),
    (b"bad output\n", False),
])
def test_darwin_cleanup_requires_zombie_leader_and_no_live_group_members(monkeypatch, rows, expected):
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, rows),
    )
    assert _worker._darwin_group_exited(12, 1) is expected
