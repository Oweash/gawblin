import io
import json

import pytest

from gawblin import cli


@pytest.fixture
def view_scan(monkeypatch, tmp_path):
    entries = [
        ("tests/test_demo.py", "example-highentropy-123"),
        ("src/config.py", "generic-highentropy-456"),
        ("src/provider.py", "ghp_FixtureFakeValue0123456789"),
    ]
    raw = [{
        "RuleID": "generic-api-key", "File": name, "Commit": "a" * 40,
        "StartLine": 10, "StartColumn": 5, "Secret": value,
    } for name, value in entries]
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(raw).encode())
    return ["scan", str(tmp_path)]


def test_report_views_sort_and_filter_in_both_formats(view_scan, tmp_path, capsys):
    assert cli.main([*view_scan, "--format", "json"]) == 1
    result = json.loads(capsys.readouterr().out)
    items = result["findings"]
    assert [item["severity"]["level"] for item in items] == ["high", "medium", "low"]
    assert result["schema_version"] == 2
    args = [*view_scan, "--priority", "low"]
    assert cli.main([*args, "--format", "json"]) == 1
    filtered = json.loads(capsys.readouterr().out)
    assert [item["location"]["file"] for item in filtered["findings"]] == ["tests/test_demo.py"]
    assert filtered["summary"]["total"] == 3 and filtered["summary"]["displayed"] == 1
    assert cli.main(args) == 1
    markdown = capsys.readouterr().out
    assert "tests/test_demo.py" in markdown and "src/provider.py" not in markdown
    assert markdown.index("A match can be") < markdown.index("### Finding")
    assert cli.main([*view_scan, "--priority", "high", "--format", "json"]) == 1
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 1
    assert cli.main([*view_scan, "--priority", "medium", "--format", "json"]) == 1
    assert [item["location"]["file"] for item in json.loads(capsys.readouterr().out)["findings"]] == ["src/config.py"]


@pytest.mark.parametrize("save", [False, True])
def test_retired_scan_review_flags_cannot_create_a_sidecar(
    view_scan, tmp_path, capsys, monkeypatch, save,
):
    monkeypatch.setattr("sys.stdin", io.StringIO("3\nf\n2026-12-13\n42\n\n"))
    sidecar = tmp_path / "new-reviews.json"
    save_args = ["--save-reviews", str(sidecar)] if save else []
    with pytest.raises(SystemExit) as failure:
        cli.main([*view_scan, "--review", "--reviewed-only", "--format", "json", *save_args])
    assert failure.value.code == 2
    stdout, stderr = capsys.readouterr()
    assert not stdout and "unrecognized arguments" in stderr
    assert "example-highentropy-123" not in stdout + stderr
    assert not sidecar.exists()


def test_scan_without_review_creates_no_sidecar(view_scan, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    sidecar = tmp_path / "reviews.json"
    assert cli.main(view_scan) == 1
    assert "Findings — 3 total, 3 displayed" in capsys.readouterr().out
    assert not sidecar.exists()


def test_retired_review_option_preserves_existing_sidecar(view_scan, tmp_path, capsys, monkeypatch):
    sidecar = tmp_path / "existing.json"
    sidecar.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit) as failure:
        cli.main([*view_scan, "--review", "--save-reviews", str(sidecar)])
    assert failure.value.code == 2
    assert sidecar.read_text(encoding="utf-8") == "{}"
    assert "unrecognized arguments" in capsys.readouterr().err


def test_markdown_output_and_no_sidecar_by_default(view_scan, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("3\nf\n2026-12-13\n\n\n"))
    destination = tmp_path / "reviewed.md"
    assert cli.main([*view_scan, "--priority", "low", "--output", str(destination)]) == 1
    stdout, stderr = capsys.readouterr()
    assert not stdout and "Finding to review" not in stderr
    report = destination.read_text(encoding="utf-8")
    assert "likely-fixture" in report
    assert "tests/test_demo.py" in report and "src/config.py" not in report
    assert "example-highentropy-123" not in report + stderr
    assert not list(tmp_path.glob("*.json"))


def test_report_distinguishes_same_path_in_two_commits(view_scan, monkeypatch, capsys):
    original = json.loads(cli.run_gitleaks(view_scan[1]))
    original.append({**original[-1], "Commit": "b" * 40, "Secret": "ghp_OtherFakeValue0123456789"})
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(original).encode())
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert cli.main([*view_scan, "--format", "json"]) == 1
    stdout, stderr = capsys.readouterr()
    candidates = [item for item in json.loads(stdout)["findings"] if item["location"]["file"] == "src/provider.py"]
    assert len(candidates) == 2
    assert {item["location"]["commit"] for item in candidates} == {"a" * 40, "b" * 40}
    assert len({item["finding_id"] for item in candidates}) == 2
    assert all(item["detection"]["rule_id"] == "generic-api-key" and item["secret_masked"] == "ghp_****" for item in candidates)
    assert "ghp_OtherFakeValue0123456789" not in stdout + stderr
