"""Set the wheel platform when a verified Windows payload is staged."""

from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel

_BUNDLED = (Path(__file__).parent / "src/gawblin/_vendor/gitleaks.exe").is_file()


class WindowsBundleWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        return "py3", "none", "win_amd64"


setup(cmdclass={"bdist_wheel": WindowsBundleWheel} if _BUNDLED else {})
