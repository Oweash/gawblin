"""Smoke-test the guided install using a disposable destination."""

import argparse
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

parser = argparse.ArgumentParser()
parser.add_argument("package", type=Path, nargs="?")
parser.add_argument("--failures-only", action="store_true")
args = parser.parse_args()
root = Path.cwd()
windows = os.name == "nt"
env = {**os.environ, "CI": "1"}
installer = (
    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(root / "scripts/install.ps1")]
    if windows else ["sh", str(root / "scripts/install.sh")]
)


def run(argv, *, environment=env):
    return subprocess.run(
        argv, env=environment, capture_output=True, text=True, timeout=150, check=False,
    )


with TemporaryDirectory(prefix="gawblin install ") as directory:
    scratch = Path(directory)
    missing = run([*installer, str(scratch / "missing.whl"), str(scratch / "unused")])
    assert missing.returncode != 0 and "package" in missing.stderr.lower(), missing.stderr
    assert not (scratch / "unused").exists()
    fake_bin = scratch / "fake launcher"
    fake_bin.mkdir()
    fake_python = fake_bin / ("python.cmd" if windows else "python3")
    fake_python.write_text("@exit /b 0\n" if windows else "#!/bin/sh\nexit 0\n", encoding="ascii")
    fake_python.chmod(0o700)
    fake_env = {**env, "PATH": str(fake_bin) + os.pathsep + env["PATH"]}
    no_launcher = run([*installer, str(root), str(scratch / "no launcher")], environment=fake_env)
    assert no_launcher.returncode != 0 and "launcher" in no_launcher.stderr.lower(), no_launcher.stderr
    bad_package = scratch / "invalid source"
    bad_package.mkdir()
    failed = run([*installer, str(bad_package), str(scratch / "failed env")])
    assert failed.returncode != 0 and "install" in failed.stderr.lower(), failed.stderr
    assert "GAWBLIN" not in failed.stderr and "GAWBLIN" not in failed.stdout
    if not args.failures_only:
        assert args.package is not None
        package = args.package.resolve()
        if package.is_dir():
            wheels = list(package.glob("gawblin-*.whl"))
            assert len(wheels) == 1, "Expected exactly one Gawblin wheel"
            package = wheels[0]
        destination = scratch / "installed env"
        installed = run([*installer, str(package), str(destination)])
        assert installed.returncode == 0, installed.stderr
        bin_dir = destination / ("Scripts" if windows else "bin")
        python = bin_dir / ("python.exe" if windows else "python")
        launcher = bin_dir / ("gawblin.exe" if windows else "gawblin")
        for command in ([str(python), "-m", "gawblin"], [str(launcher)]):
            welcome = run([*command, "welcome"])
            assert welcome.returncode == 0 and not welcome.stdout and not welcome.stderr, welcome.stderr
        metadata = run([
            str(python), "-c",
            ("from gawblin.cli import PROVIDERS_DIR; from gawblin.providers import load_providers; "
             "assert 'github' in load_providers(PROVIDERS_DIR)"),
        ])
        assert metadata.returncode == 0, metadata.stderr
print("Guided installation smoke checks passed")
