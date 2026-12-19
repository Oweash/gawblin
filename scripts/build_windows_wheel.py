"""Build a Windows x64 wheel from the verified Gitleaks release archive."""

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ARCHIVE_SHA256 = "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"


def stage_payload(archive: Path, destination: Path) -> None:
    with archive.open("rb") as source:
        digest = hashlib.sha256()
        for block in iter(lambda: source.read(65536), b""):
            digest.update(block)
        if digest.hexdigest() != ARCHIVE_SHA256:
            raise ValueError("Gitleaks Windows x64 archive checksum mismatch")
        source.seek(0)
        with ZipFile(source) as release:
            destination.mkdir()
            for name, target in (("gitleaks.exe", "gitleaks.exe"), ("LICENSE", "GITLEAKS-LICENSE")):
                with release.open(name) as item, (destination / target).open("xb") as output:
                    shutil.copyfileobj(item, output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("wheel_directory", type=Path)
    arguments = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="gawblin-wheel-") as directory:
        stage = Path(directory)
        for name in ("README.md", "pyproject.toml", "setup.py"):
            shutil.copy2(root / name, stage / name)
        shutil.copytree(
            root / "src" / "gawblin", stage / "src" / "gawblin",
            ignore=shutil.ignore_patterns("__pycache__", "_vendor"),
        )
        try:
            stage_payload(arguments.archive, stage / "src" / "gawblin" / "_vendor")
        except (OSError, ValueError, KeyError) as error:
            parser.exit(1, f"{error}\n")
        return subprocess.run([
            sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
            "--no-index", "--wheel-dir", str(arguments.wheel_directory.resolve()), str(stage),
        ], check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
