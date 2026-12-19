"""Start the selected Gitleaks binary only after the worker's start frame."""

import sys


def git_scan_environment() -> dict[str, str]:
    """Keep Git discovery rooted at the requested path with read-only controls."""
    import os

    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    # A ceiling can only restrict the repositories Git discovers above the target.
    ceiling = os.environ.get("GIT_CEILING_DIRECTORIES")
    if ceiling is not None:
        env["GIT_CEILING_DIRECTORIES"] = ceiling
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
    })
    return env


def main() -> int:
    # The supervisor sends this byte only after establishing containment.
    # This script runs by absolute path in Python's isolated mode.
    if sys.stdin.buffer.read(1) != b"\x01":
        return 2

    import subprocess

    try:
        return subprocess.run(
            sys.argv[1:],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=sys.stdout.buffer,
            stderr=subprocess.DEVNULL,
            env=git_scan_environment(),
        ).returncode
    except OSError:
        return 2


if __name__ == "__main__":
    sys.exit(main())
