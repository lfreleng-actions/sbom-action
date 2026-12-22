# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for real CycloneDX Maven BOM shapes."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from scripts import maven_merge


class GapError(unittest.TestCase):
    """Checks guidance for a reactor module whose BOM is missing."""

    @unittest.expectedFailure
    def test_names_plugin_skip_setting_for_missing_modules(self) -> None:
        """Explain how skipNotDeployed can leave a reactor module gap."""
        with tempfile.TemporaryDirectory() as temporary:
            top = Path(temporary)
            gaps = [str(top / "module" / "pom.xml")]
            with self.assertRaises(maven_merge.MergeError) as caught:
                maven_merge.check_gaps(gaps, str(top), "fail", gaps)

            message = str(caught.exception)
            self.assertIn("-Dcyclonedx.skipNotDeployed=false", message)
            self.assertIn("maven.deploy.skip", message)
            advice = "merge_missing_policy to 'warn' to merge the rest."
            hint = (
                "Maven 4 finds some of these itself; if the build ran with"
                + " maven.project.discoverSubprojects=false, set"
                + " merge_discover_subprojects to 'false'."
            )
            self.assertTrue(message.endswith(f"{advice} {hint}"))

            with redirect_stdout(io.StringIO()):
                maven_merge.check_gaps(gaps, str(top), "warn")
