"""Verify an installed Windows wheel can scan with no Gitleaks on PATH."""

import argparse
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path
from tempfile import TemporaryDirectory


def run(command, *, cwd, env, expected=0):
    result = subprocess.run(
        command, cwd=cwd, env=env, capture_output=True, text=True, timeout=90, check=False,
    )
    if result.returncode != expected:
        raise RuntimeError(f"Expected exit {expected}, got {result.returncode}: {result.stderr}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    git = Path(shutil.which("git") or "")
    windows = Path(os.environ["SystemRoot"])
    environment = {
        **os.environ,
        "PATH": os.pathsep.join(map(str, (git.parent, windows / "System32", windows))),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "CI": "1",
    }
    environment.pop("PYTHONPATH", None)
    if not git.is_file() or shutil.which("gitleaks", path=environment["PATH"]):
        raise RuntimeError("The isolated smoke environment must have Git and no Gitleaks on PATH")
    with TemporaryDirectory(prefix="gawblin bundle ") as directory:
        scratch = Path(directory)
        install = scratch / "installed"
        venv.EnvBuilder(with_pip=True, system_site_packages=True).create(install)
        python = str(install / "Scripts" / "python.exe")
        launcher = str(install / "Scripts" / "gawblin.exe")
        run([
            python, "-m", "pip", "install", "--disable-pip-version-check", "--no-index",
            "--no-deps", "--force-reinstall", str(args.wheel.resolve()),
        ], cwd=scratch, env=environment)
        run([
            python, "-c",
            (
                 "from gawblin.detection import provider_display_name; "
                "assert provider_display_name('github') == 'GitHub'"
            ),
        ], cwd=scratch, env=environment)
        run([
            python, "-c",
            (
                "import sys; from pathlib import Path; from gawblin.preflight import select_gitleaks; "
                "assert select_gitleaks().is_relative_to(Path(sys.prefix).resolve())"
            ),
        ], cwd=scratch, env=environment)
        repo = scratch / "fixture"
        repo.mkdir()
        run([str(git), "init", "-q"], cwd=repo, env=environment)
        fake = "ghp_" + "FAKE7f3k8B1z6Xp9HQ54d8M2tN6qW7rC3jY0"
        (repo / "demo.env").write_text(f"GITHUB_TOKEN={fake}\n", encoding="ascii")
        run([str(git), "add", "demo.env"], cwd=repo, env=environment)
        run([
            str(git), "-c", f"core.hooksPath={scratch / 'no hooks'}",
            "-c", "user.name=Demo", "-c", "user.email=demo@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Add synthetic token",
        ], cwd=repo, env=environment)
        for command in ([launcher], [python, "-m", "gawblin"]):
            raw = run([*command, "scan", str(repo), "--format", "json"],
                      cwd=scratch, env=environment, expected=1)
            report = json.loads(raw)
            summary = report["summary"]
            if (
                summary["total"] != 1
                or report["findings"][0]["provider"]["name"] != "GitHub" or fake in raw
            ):
                raise RuntimeError("Expected exactly one masked GitHub finding")
            finding = report["findings"][0]
            if report["schema_version"] != 2 or finding["provider"]["basis"] != "pattern":
                raise RuntimeError("Expected registry attribution in schema v2")
            args = [*command, "scan", str(repo)]
            markdown = run(args, cwd=scratch, env=environment, expected=1)
            if finding["activity"]["state"] != "unknown" or "Detection and provider" not in markdown or fake in markdown:
                raise RuntimeError("Expected independently masked offline output in both report formats")
        mock_key = bytes(range(32))
        key_value = "synthetic-cloudflare-key-used-only-by-wheel-test"
        identifier = "wheel-token-id"
        parts = ["cloudflare", "cloudflare-account-token", "wheel-account"]
        fingerprint = hmac.new(
            mock_key, json.dumps(["gawblin-binding-v1", *parts, key_value], separators=(",", ":")).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        config = scratch / "provider.json"
        config.write_text(json.dumps({
            "version": 1, "fingerprint_key_env": "GAWBLIN_WHEEL_TEST_KEY",
            "connections": [{"provider": "cloudflare", "scope": "wheel-account", "identity": "env:WHEEL_TEST_IDENTITY"}],
            "bindings": [{
                "provider": parts[0], "credential_type": parts[1], "scope": parts[2],
                "identifier": identifier, "fingerprint": fingerprint,
            }],
        }), encoding="utf-8")
        environment["GAWBLIN_WHEEL_TEST_KEY"] = mock_key.hex()
        mock_scan = """import json, sys
from gawblin import cli
from gawblin.status_adapters.cloudflare import CloudflareAdapter
repo, config, fmt, fake, identifier = sys.argv[1:]
rows = [{"RuleID": "cloudflare-api-key", "File": "tests/example.txt",
         "Commit": "a" * 40, "StartLine": 1, "Secret": fake}]
def metadata(operation, parameters, connection):
    assert fake not in repr(parameters)
    return {"success": True, "result": {"id": identifier, "status": "active"}}
cli.run_gitleaks = lambda path: json.dumps(rows).encode()
cli.default_adapters = lambda: {"cloudflare": CloudflareAdapter(metadata)}
sys.exit(cli.main(["scan", repo, "--provider-config", config, "--format", fmt]))
"""
        for fmt in ("json", "markdown"):
            raw = run([python, "-c", mock_scan, str(repo), str(config), fmt, key_value, identifier],
                      cwd=scratch, env=environment, expected=1)
            if any(value in raw for value in (key_value, identifier, mock_key.hex(), fingerprint)):
                raise RuntimeError("Mock provider output contains private lookup data")
            if fmt == "json":
                entry = json.loads(raw)["findings"][0]
                if entry["activity"]["state"] != "active" or entry["severity"]["level"] != "high":
                    raise RuntimeError("Mock provider result did not appear in the packaged JSON scan")
            elif "Active key records" not in raw:
                raise RuntimeError("Mock provider result did not appear in the packaged Markdown scan")
    print("Both Windows entry points scanned with bundled Gitleaks and produced both v2 report formats")


if __name__ == "__main__":
    sys.exit(main())
