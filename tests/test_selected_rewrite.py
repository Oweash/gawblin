import json

import pytest

from gawblin import cli


@pytest.fixture
def rewrite_fixture(monkeypatch, tmp_path, capsys):
    values = ["synthetic-selected-value", "synthetic-other-value"]
    rows = [{
        "RuleID": "generic-api-key", "File": f"src/{index}.py", "Commit": "a" * 40,
        "StartLine": 1, "StartColumn": 2, "Secret": value,
    } for index, value in enumerate(values)]
    monkeypatch.setattr(cli, "_is_git_directory", lambda _: True)
    monkeypatch.setattr(cli, "run_gitleaks", lambda _: json.dumps(rows).encode())
    monkeypatch.setattr(cli, "snapshot_history", lambda _: object())
    calls = []

    def history(path, detected, actionable, state, *, dry_run, terminal):
        calls.append((len(detected), [item.secret for item in actionable], dry_run))
        return 0

    monkeypatch.setattr(cli, "_history_action", history)
    assert cli.main(["scan", str(tmp_path), "--format", "json"]) == 1
    first = json.loads(capsys.readouterr().out)["findings"][0]["finding_id"]
    return ["rewrite", str(tmp_path), "--finding-id", first], first, rows, calls


def test_selected_preview_shows_only_the_selected_value(rewrite_fixture):
    args, _, _, calls = rewrite_fixture
    assert cli.main([*args, "--dry-run"]) == 0
    assert calls == [(2, ["synthetic-selected-value"], True)]


@pytest.mark.parametrize("case", ["no-review", "false-positive", "confirmed", "missing", "ambiguous"])
def test_selected_rewrite_checks_confirmation_evidence_and_current_identity(
    rewrite_fixture, tmp_path, capsys, case,
):
    args, identifier, rows, calls = rewrite_fixture
    if case in {"false-positive", "confirmed"}:
        source = tmp_path / "reviews.json"
        source.write_text(json.dumps({identifier: {
            "credential_status": "confirmed-credential" if case == "confirmed" else "false-positive",
            "activity_status": "unknown",
            "evidence": {"source": "code-review", "observed_on": "2026-12-13"},
        }}), encoding="utf-8")
        args.extend(["--reviews", str(source)])
    if case == "missing":
        args[-1] = "f" * 64
        args.append("--dry-run")
    if case == "ambiguous":
        rows.append({**rows[0], "Secret": "synthetic-ambiguous-value"})
        args.append("--dry-run")
    if case == "confirmed":
        assert cli.main(args) == 0
        assert calls == [(2, ["synthetic-selected-value"], False)]
    else:
        assert cli.main(args) == 2
        assert not calls
        assert "synthetic-selected-value" not in capsys.readouterr().err


def test_selected_rewrite_rejects_substring_of_another_finding(rewrite_fixture, capsys):
    args, _, rows, calls = rewrite_fixture
    rows[1]["Secret"] = "prefix-synthetic-selected-value-suffix"
    assert cli.main([*args, "--dry-run"]) == 2
    assert not calls
    assert "synthetic-selected-value" not in capsys.readouterr().err
