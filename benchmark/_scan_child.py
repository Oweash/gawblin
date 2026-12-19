"""Gated subprocess entry point for fixture scanners."""

import json
import os
import runpy
import subprocess
import sys
from pathlib import Path


def main() -> int:
    if sys.stdin.buffer.read(1) != b"\x01":
        return 2
    from benchmark.make_corpus import child_environment

    action, work, target, *arguments = sys.argv[1:]
    env = child_environment(Path(work))
    os.environ.clear()
    os.environ.update(env)
    if action == "gawblin":
        sys.argv = ["gawblin", "scan", target, "--format", "json"]
        runpy.run_module("gawblin", run_name="__main__")
        return 2
    if action == "gitleaks":
        from gawblin.scanner import run_gitleaks

        try:
            payload = run_gitleaks(target)
        except RuntimeError:
            return 2
        sys.stdout.buffer.write(payload)
        return 10 if json.loads(payload) else 0
    if action == "trufflehog":
        return subprocess.run(
            [target, *arguments], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
    return 2


if __name__ == "__main__":
    project = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(project / "src"), str(project)]
    sys.exit(main())
