# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the pip options the python backend installs its tools with.

A dependency of the package managers whose newest release has no wheel
for the job's Python must not fail the install while an older release
has one. Each test builds a local --find-links directory holding such a
dependency and installs it with the options action.yaml passes, so no
package index is involved. cyclonedx-bom is installed with uv instead,
from tools/python/uv.lock or at a requested version.

Run from the repository root, in an environment holding pip:
python -m unittest discover -s tests/python -t .
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ACTION = Path(__file__).resolve().parents[2] / "action.yaml"

# The pip install that sets up the package managers' environment
TOOL_INSTALL = re.compile(
    r'"\$\{(?P<venv>tools)\}/bin/python" -I -m pip install' + r"(?P<args>.*?); then",
    re.DOTALL,
)


def tool_install_options() -> dict[str, list[str]]:
    """Return the options of each tool install in action.yaml."""
    text = ACTION.read_text(encoding="utf-8")
    options: dict[str, list[str]] = {}
    for match in TOOL_INSTALL.finditer(text):
        args = re.sub(r"\\\n\s*", " ", match["args"])
        options[match["venv"]] = [
            token for token in shlex.split(args) if token.startswith("--")
        ]
    return options


def write_wheel(directory: Path, version: str) -> None:
    """Write a pure-Python wheel of demo-dep at the given version."""
    dist_info = f"demo_dep-{version}.dist-info"
    files = {
        "demo_dep/__init__.py": f'VERSION = "{version}"\n',
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: demo-dep\nVersion: {version}\n"
        ),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: test\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }
    record: list[str] = []
    for name, content in files.items():
        digest = hashlib.sha256(content.encode()).digest()
        encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        record.append(f"{name},sha256={encoded},{len(content.encode())}")
    record.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = "\n".join(record) + "\n"
    wheel = directory / f"demo_dep-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)


def write_failing_sdist(directory: Path, version: str) -> None:
    """Write a source-only release of demo-dep that cannot be built.

    Its in-tree build backend fails every hook, as a release needing C
    headers the runner lacks would.
    """
    root = f"demo_dep-{version}"
    files = {
        f"{root}/PKG-INFO": (
            f"Metadata-Version: 2.1\nName: demo-dep\nVersion: {version}\n"
        ),
        f"{root}/pyproject.toml": (
            "[build-system]\nrequires = []\n"
            'build-backend = "backend"\nbackend-path = ["."]\n'
        ),
        f"{root}/backend.py": (
            "def __getattr__(name):\n"
            '    raise SystemExit("demo-dep cannot be built here")\n'
        ),
    }
    with tarfile.open(directory / f"{root}.tar.gz", "w:gz") as archive:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def write_links(scratch: Path) -> Path:
    """Write a links directory: a 1.0 wheel and a failing 2.0 sdist."""
    links = scratch / "links"
    links.mkdir()
    write_wheel(links, "1.0")
    write_failing_sdist(links, "2.0")
    return links


def pip_install(
    links: Path, target: Path, options: list[str]
) -> subprocess.CompletedProcess[str]:
    """Install demo-dep from the links directory alone."""
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "install",
            "--isolated",
            "--no-index",
            "--find-links",
            str(links),
            "--target",
            str(target),
            *options,
            "demo-dep",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


class ToolInstallTest(unittest.TestCase):
    """The tool installs take an older wheel over a newer sdist."""

    def test_tool_install_found(self) -> None:
        self.assertEqual(set(tool_install_options()), {"tools"})

    def test_fixture_fails_without_preferring_wheels(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            scratch = Path(name)
            links = write_links(scratch)
            result = pip_install(links, scratch / "target", [])
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_tool_installs_take_the_older_wheel(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            scratch = Path(name)
            links = write_links(scratch)
            for venv, options in tool_install_options().items():
                with self.subTest(venv=venv):
                    target = scratch / venv
                    result = pip_install(links, target, options)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(
                        (target / "demo_dep-1.0.dist-info").is_dir(),
                        sorted(path.name for path in target.iterdir()),
                    )


if __name__ == "__main__":
    _ = unittest.main()
