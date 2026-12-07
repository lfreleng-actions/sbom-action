# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the tool versions pinned under tools/.

action.yaml reads these pins when a tool version input is empty, and
Dependabot rewrites them, so the tests check their shape and floors
rather than any one version. Run from the repository root:
python -m unittest discover -s tests/python -t .
"""

from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path
from typing import cast

TOOLS = Path(__file__).resolve().parents[2] / "tools"

# The patterns action.yaml reads each pin with, one line each
MAVEN_PIN = re.compile(
    r"^ *<cyclonedx-maven-plugin\.version>([^<]*)"
    + r"</cyclonedx-maven-plugin\.version> *$",
    re.MULTILINE,
)
GRADLE_PIN = re.compile(r'^ *cyclonedx-gradle-plugin *= *"([^"]*)" *$', re.MULTILINE)

# The floors action.yaml enforces on the same values
MAVEN_FLOOR = (2, 8, 0)
GRADLE_FLOOR = (3, 0, 0)
CYCLONEDX_PY_FLOOR = (4, 0, 0)


def release(version: str) -> tuple[int, ...]:
    """Return a dotted numeric version as a tuple, as the action accepts."""
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", version):
        raise ValueError(f"not a dotted numeric version: {version!r}")
    return tuple(int(part) for part in version.split("."))


def only_match(pattern: re.Pattern[str], path: Path) -> str:
    """Return the single value the pattern finds in the file."""
    found = pattern.findall(path.read_text(encoding="utf-8"))
    if len(found) != 1:
        raise AssertionError(f"{path}: {len(found)} matches, expected 1")
    return cast("str", found[0])


def pyproject_pin() -> str:
    """Return the cyclonedx-bom version tools/python/pyproject.toml pins."""
    with (TOOLS / "python" / "pyproject.toml").open("rb") as handle:
        project = cast("dict[str, object]", tomllib.load(handle)["project"])
    dependencies = cast("list[str]", project["dependencies"])
    pins = [
        match[1]
        for dependency in dependencies
        if (match := re.fullmatch(r"cyclonedx-bom==(\S+)", dependency))
    ]
    if len(pins) != 1:
        raise AssertionError(f"{len(pins)} cyclonedx-bom== pins, expected 1")
    return pins[0]


def lock_pin() -> str:
    """Return the cyclonedx-bom version tools/python/uv.lock records."""
    with (TOOLS / "python" / "uv.lock").open("rb") as handle:
        packages = cast("list[dict[str, str]]", tomllib.load(handle)["package"])
    versions = [
        package["version"] for package in packages if package["name"] == "cyclonedx-bom"
    ]
    if len(versions) != 1:
        raise AssertionError(f"{len(versions)} cyclonedx-bom entries")
    return versions[0]


class ToolPinsTest(unittest.TestCase):
    """Each pin is readable, consistent and at or above its floor."""

    def test_pyproject_and_lock_agree(self) -> None:
        self.assertEqual(pyproject_pin(), lock_pin())

    def test_cyclonedx_py_meets_floor(self) -> None:
        self.assertGreaterEqual(release(lock_pin()), CYCLONEDX_PY_FLOOR)

    def test_maven_plugin_meets_floor(self) -> None:
        version = only_match(MAVEN_PIN, TOOLS / "maven" / "pom.xml")
        self.assertGreaterEqual(release(version), MAVEN_FLOOR)

    def test_gradle_plugin_meets_floor(self) -> None:
        catalog = TOOLS / "gradle" / "gradle" / "libs.versions.toml"
        version = only_match(GRADLE_PIN, catalog)
        self.assertGreaterEqual(release(version), GRADLE_FLOOR)


if __name__ == "__main__":
    _ = unittest.main()
