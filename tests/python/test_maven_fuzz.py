# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Replay Maven fuzz seeds and verify each oracle rejects a wrong result."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.maven_discovery import ReactorError
from scripts.maven_refs import MergeError
from tests.python import fuzz_maven_merge, fuzz_maven_pom, fuzz_maven_version


class MavenFuzzReplay(unittest.TestCase):
    """Keep the seed corpus useful without requiring Atheris."""

    def test_importing_harnesses_does_not_change_import_path(self) -> None:
        root = Path(__file__).resolve().parents[2]
        script = (
            "import sys\n"
            f"sys.path.insert(0, {str(root)!r})\n"
            "before = sys.path.copy()\n"
            "from tests.python import fuzz_maven_merge, fuzz_maven_pom, "
            "fuzz_maven_version\n"
            "assert sys.path == before\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_version_seeds_and_oracles(self) -> None:
        for seed in fuzz_maven_version.SEEDS:
            with self.subTest(seed=seed[:16]):
                fuzz_maven_version.check_input(seed)
        with self.assertRaises(AssertionError):
            fuzz_maven_version.require_bool(None)
        with self.assertRaises(AssertionError):
            fuzz_maven_version.require_order(1, 1)
        with self.assertRaises(AssertionError):
            fuzz_maven_version.require_reflexive(1)

    def test_pom_seeds_and_oracles(self) -> None:
        for seed in fuzz_maven_pom.SEEDS:
            with self.subTest(seed=seed[:16]):
                fuzz_maven_pom.check_input(seed)
        with self.assertRaises(AssertionError):
            fuzz_maven_pom.require_refused(True, False)
        with self.assertRaises(AssertionError):
            fuzz_maven_pom.require_pom_outcome(False, None, False)
        with patch(
            "scripts.maven_discovery.refuse_document_type",
            side_effect=ReactorError("always rejects"),
        ):
            with self.assertRaises(AssertionError):
                fuzz_maven_pom.check_input(fuzz_maven_pom.POM_SEEDS[0])
        with patch(
            "scripts.maven_discovery.read_pom",
            side_effect=ReactorError("always rejects"),
        ):
            with self.assertRaises(AssertionError):
                fuzz_maven_pom.check_input(fuzz_maven_pom.POM_SEEDS[0])

    def test_merge_seeds_and_oracle(self) -> None:
        for seed in fuzz_maven_merge.SEEDS:
            with self.subTest(seed=seed[:16]):
                fuzz_maven_merge.check_input(seed)
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.require_unique_refs(["duplicate", "duplicate"])
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document({})
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {"bom-ref": "reactor:root"},
                    },
                    "components": [{"bom-ref": "reactor:root"}],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {
                            "bom-ref": "reactor:root",
                            "experimental": {
                                "unrecognizedType": {
                                    "items": [{"payload": {"bom-ref": "reactor:other"}}]
                                }
                            },
                        },
                    },
                    "components": [{"bom-ref": "pkg:maven/example/api@1"}],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        organization_fields = (
            {"supplier": {"name": "supplier", "bom-ref": "reactor:other"}},
            {"manufacturer": {"name": "maker", "bom-ref": "reactor:other"}},
            {
                "supplier": {
                    "name": "supplier",
                    "contact": [{"name": "contact", "bom-ref": "reactor:other"}],
                }
            },
            {
                "manufacturer": {
                    "name": "maker",
                    "contact": [{"name": "contact", "bom-ref": "reactor:other"}],
                }
            },
            {"authors": [{"name": "author", "bom-ref": "reactor:other"}]},
            {"supplier": {"name": "supplier", "bom-ref": "pkg:maven/example/api@1"}},
            {"manufacturer": {"name": "maker", "bom-ref": "pkg:maven/example/api@1"}},
            {
                "supplier": {
                    "name": "supplier",
                    "contact": [
                        {"name": "contact", "bom-ref": "pkg:maven/example/api@1"}
                    ],
                }
            },
            {
                "manufacturer": {
                    "name": "maker",
                    "contact": [
                        {"name": "contact", "bom-ref": "pkg:maven/example/api@1"}
                    ],
                }
            },
            {"authors": [{"name": "author", "bom-ref": "pkg:maven/example/api@1"}]},
        )
        for component_fields in organization_fields:
            with (
                self.subTest(component_fields=component_fields),
                self.assertRaises(AssertionError),
            ):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {
                                "bom-ref": "reactor:root",
                                **component_fields,
                            },
                        },
                        "components": [{"bom-ref": "pkg:maven/example/api@1"}],
                        "dependencies": [{"ref": "reactor:root"}],
                    }
                )
        for field_value in (
            {"data": [{"bom-ref": "reactor:root"}]},
            {"modelCard": {"bom-ref": "reactor:root"}},
            {
                "modelCard": {
                    "modelParameters": {
                        "datasets": [{"bom-ref": "reactor:root"}],
                    },
                },
            },
            {"data": [{"bom-ref": "pkg:maven/example/api@1"}]},
            {"modelCard": {"bom-ref": "pkg:maven/example/api@1"}},
            {
                "modelCard": {
                    "modelParameters": {
                        "datasets": [{"bom-ref": "pkg:maven/example/api@1"}],
                    },
                },
            },
        ):
            with (
                self.subTest(field_value=field_value),
                self.assertRaises(AssertionError),
            ):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {
                                "bom-ref": "reactor:root",
                                **field_value,
                            },
                        },
                        "components": [
                            {"bom-ref": "pkg:maven/example/api@1"},
                        ],
                        "dependencies": [{"ref": "reactor:root"}],
                    }
                )
        for evidence_license in (
            {"license": {"id": "MIT", "bom-ref": "reactor:root"}},
            {"expression": "MIT", "bom-ref": "reactor:root"},
        ):
            with (
                self.subTest(evidence_license=evidence_license),
                self.assertRaises(AssertionError),
            ):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {
                                "bom-ref": "reactor:root",
                                "evidence": {"licenses": [evidence_license]},
                            },
                        },
                        "components": [],
                        "dependencies": [{"ref": "reactor:root"}],
                    }
                )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {
                            "bom-ref": "reactor:root",
                            "evidence": {"occurrences": [{"bom-ref": "reactor:root"}]},
                        }
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {
                            "bom-ref": "reactor:root",
                            "licenses": [
                                {"expression": "MIT", "bom-ref": "reactor:root"}
                            ],
                        }
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {
                            "bom-ref": "reactor:root",
                            "licenses": [
                                {"license": {"id": "MIT", "bom-ref": "reactor:root"}}
                            ],
                        }
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {"bom-ref": "reactor:root"},
                        "tools": {
                            "services": [
                                {
                                    "name": "generator",
                                    "services": [
                                        {
                                            "name": "nested",
                                            "bom-ref": "pkg:maven/example/service@1",
                                            "licenses": [
                                                {
                                                    "license": {
                                                        "id": "MIT",
                                                        "bom-ref": (
                                                            "pkg:maven/example/service@1"
                                                        ),
                                                    }
                                                }
                                            ],
                                        }
                                    ],
                                }
                            ]
                        },
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {"component": {"bom-ref": "reactor:root"}},
                    "components": [
                        {
                            "bom-ref": "pkg:maven/example/lib@1",
                            "licenses": [
                                {
                                    "license": {
                                        "id": "MIT",
                                        "bom-ref": "pkg:maven/example/lib@1",
                                    }
                                }
                            ],
                        }
                    ],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        for field in ("ancestors", "descendants", "variants"):
            with self.subTest(pedigree_field=field), self.assertRaises(AssertionError):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {
                                "bom-ref": "reactor:root",
                                "pedigree": {
                                    field: [{"bom-ref": "reactor:root"}],
                                },
                            },
                        },
                        "components": [],
                        "dependencies": [{"ref": "reactor:root"}],
                    }
                )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {
                            "bom-ref": "reactor:root",
                            "components": [{"bom-ref": "reactor:root"}],
                        },
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {"component": {"bom-ref": "reactor:root"}},
                    "components": [
                        {
                            "bom-ref": "pkg:maven/example/lib@1",
                            "components": [{"bom-ref": "pkg:maven/example/lib@1"}],
                        }
                    ],
                    "dependencies": [{"ref": "reactor:root"}],
                }
            )
        for tool_key in ("components", "services"):
            with self.subTest(tool_key=tool_key), self.assertRaises(AssertionError):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {"bom-ref": "reactor:reactor"},
                            "tools": {
                                tool_key: [{"bom-ref": "reactor:reactor"}],
                            },
                        },
                        "components": [],
                        "dependencies": [{"ref": "reactor:reactor"}],
                    }
                )
        for provider in (
            {"name": "vendor", "bom-ref": "reactor:other"},
            {"name": "vendor", "bom-ref": "pkg:maven/example/api@1"},
            {
                "name": "vendor",
                "contact": [{"name": "contact", "bom-ref": "reactor:other"}],
            },
            {
                "name": "vendor",
                "contact": [{"name": "contact", "bom-ref": "pkg:maven/example/api@1"}],
            },
        ):
            with self.subTest(provider=provider), self.assertRaises(AssertionError):
                fuzz_maven_merge.check_document(
                    {
                        "metadata": {
                            "component": {"bom-ref": "reactor:reactor"},
                            "tools": {
                                "services": [
                                    {
                                        "name": "generator",
                                        "services": [
                                            {"name": "nested", "provider": provider}
                                        ],
                                    }
                                ]
                            },
                        },
                        "components": [{"bom-ref": "pkg:maven/example/api@1"}],
                        "dependencies": [{"ref": "reactor:reactor"}],
                    }
                )
        with self.assertRaises(AssertionError):
            fuzz_maven_merge.check_document(
                {
                    "metadata": {
                        "component": {"bom-ref": "reactor:reactor"},
                        "tools": {
                            "services": [
                                {
                                    "name": "generator",
                                    "services": [
                                        {"name": "nested", "bom-ref": "reactor:reactor"}
                                    ],
                                }
                            ]
                        },
                    },
                    "components": [],
                    "dependencies": [{"ref": "reactor:reactor"}],
                }
            )
        with patch(
            "scripts.maven_merge.load",
            side_effect=MergeError("always rejects"),
        ):
            with self.assertRaises(AssertionError):
                fuzz_maven_merge.check_input(fuzz_maven_merge.SEEDS[0])

    def test_only_harnesses_match_fuzzer_discovery(self) -> None:
        root = Path(__file__).resolve().parents[2]
        try:
            _ = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                check=True,
                capture_output=True,
            )
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("Git metadata is unavailable")
        marker = "import " + "atheris"
        result = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "grep",
                "-l",
                "-z",
                "-a",
                "-e",
                marker,
                "--",
                "*.py",
            ],
            capture_output=True,
        )
        if result.returncode not in (0, 1):
            self.fail(f"git grep failed: {result.stderr!r}")
        matches = set(result.stdout.split(b"\x00")) - {b""}
        self.assertEqual(
            matches,
            {
                b"tests/python/fuzz_maven_version.py",
                b"tests/python/fuzz_maven_pom.py",
                b"tests/python/fuzz_maven_merge.py",
            },
        )


if __name__ == "__main__":
    _ = unittest.main()
