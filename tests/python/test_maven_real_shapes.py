# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for real CycloneDX Maven BOM shapes."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import cast

from scripts import maven_merge


class GapError(unittest.TestCase):
    """Checks guidance for a reactor module whose BOM is missing."""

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
            plugin_advice = "A module that sets maven.deploy.skip writes no BOM"
            self.assertLess(message.index(advice), message.index(plugin_advice))
            self.assertTrue(message.endswith(hint))

            with redirect_stdout(io.StringIO()):
                maven_merge.check_gaps(gaps, str(top), "warn")


Document = dict[str, object]


def netconf_bom(
    ref: str,
    name: str,
    dependencies: dict[str, list[str]],
    components: list[Document] | None = None,
) -> Document:
    """Build the plugin-shaped parts of a netconf module BOM."""
    document: Document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "library",
                        "name": "cyclonedx-maven-plugin",
                        "version": "2.9.1",
                    }
                ]
            },
            "component": {
                "type": "library",
                "bom-ref": ref,
                "group": "org.opendaylight.netconf",
                "name": name,
                "version": "9.0.0",
                "purl": ref,
            },
        },
        "dependencies": [
            {"ref": source, "dependsOn": targets}
            for source, targets in dependencies.items()
        ],
    }
    if components:
        document["components"] = components
    return document


class RealModuleShapes(unittest.TestCase):
    """Pin real module BOM forms and their merged graph."""

    def merge_documents(self, documents: list[Document]) -> maven_merge.Merged:
        """Load and merge the given CycloneDX module documents."""
        with tempfile.TemporaryDirectory() as temporary:
            boms: list[maven_merge.ModuleBom] = []
            for index, document in enumerate(documents):
                path = Path(temporary) / f"{index}.json"
                _ = path.write_text(json.dumps(document), encoding="utf-8")
                boms.append(maven_merge.load(str(path), path.name))
            return maven_merge.merge(boms, "opendaylight/netconf")

    def test_merges_an_empty_aggregator_bom(self) -> None:
        """A pure aggregator with no components contributes no edges."""
        ref = (
            "pkg:maven/org.opendaylight.netconf/keystore-aggregator@9.0.0" + "?type=pom"
        )
        aggregator = netconf_bom(ref, "keystore-aggregator", {ref: []})

        merged = self.merge_documents([aggregator])

        self.assertEqual(merged.modules, 1)
        self.assertEqual(merged.others, 0)
        metadata = cast("Document", aggregator["metadata"])
        self.assertEqual(merged.document["components"], [metadata["component"]])
        self.assertEqual(
            merged.document["dependencies"],
            [
                {"ref": "reactor:opendaylight/netconf", "dependsOn": []},
                {"ref": ref, "dependsOn": []},
            ],
        )

    def test_collapses_qualified_aliases_of_a_bundle_module(self) -> None:
        """Sibling jar and cfg refs resolve to one bundle module."""
        bundle_ref = "pkg:maven/org.opendaylight.netconf/restconf-nb@9.0.0?type=bundle"
        jar_ref = "pkg:maven/org.opendaylight.netconf/restconf-nb@9.0.0?type=jar"
        cfg_ref = (
            "pkg:maven/org.opendaylight.netconf/restconf-nb@9.0.0"
            + "?classifier=config&type=cfg"
        )
        features_ref = (
            "pkg:maven/org.opendaylight.netconf/features-netconf@9.0.0?type=pom"
        )
        documents: list[Document] = [
            netconf_bom(bundle_ref, "restconf-nb", {bundle_ref: []}),
            netconf_bom(
                features_ref,
                "features-netconf",
                {
                    features_ref: [jar_ref, cfg_ref],
                    jar_ref: [cfg_ref],
                    cfg_ref: [],
                },
                [
                    {
                        "type": "library",
                        "bom-ref": jar_ref,
                        "name": "restconf-nb",
                        "purl": jar_ref,
                    },
                    {
                        "type": "library",
                        "bom-ref": cfg_ref,
                        "name": "restconf-nb",
                        "purl": cfg_ref,
                    },
                ],
            ),
        ]

        merged = self.merge_documents(documents)
        components = cast("list[Document]", merged.document["components"])
        dependencies = cast("list[Document]", merged.document["dependencies"])
        edge_map = {
            cast("str", edge["ref"]): cast("list[str]", edge["dependsOn"])
            for edge in dependencies
        }

        self.assertEqual(merged.modules, 2)
        self.assertEqual(
            sorted(cast("str", component["bom-ref"]) for component in components),
            sorted([bundle_ref, features_ref]),
        )
        self.assertEqual(edge_map[features_ref], [bundle_ref])
        bundle = next(
            component for component in components if component["bom-ref"] == bundle_ref
        )
        edge_targets = {target for targets in edge_map.values() for target in targets}
        self.assertNotIn("scope", bundle)
        self.assertTrue({jar_ref, cfg_ref}.isdisjoint(edge_targets))

    def test_preserves_third_party_classifier_variants(self) -> None:
        """Different Netty classifiers remain distinct third-party artifacts."""
        variants = [
            "pkg:maven/io.netty/netty-transport-native-epoll@4.2.2.Final"
            + "?classifier=linux-aarch_64&type=jar",
            "pkg:maven/io.netty/netty-transport-native-epoll@4.2.2.Final"
            + "?classifier=linux-riscv64&type=jar",
            "pkg:maven/io.netty/netty-transport-native-epoll@4.2.2.Final"
            + "?classifier=linux-x86_64&type=jar",
        ]
        modules = [
            ("module-a", variants[0]),
            ("module-b", variants[1]),
            ("module-c", variants[2]),
        ]
        documents: list[Document] = []
        for name, variant in modules:
            ref = f"pkg:maven/org.opendaylight.netconf/{name}@9.0.0?type=jar"
            documents.append(
                netconf_bom(
                    ref,
                    name,
                    {ref: [variant]},
                    [
                        {
                            "type": "library",
                            "bom-ref": variant,
                            "name": "netty-transport-native-epoll",
                            "purl": variant,
                        }
                    ],
                )
            )

        merged = self.merge_documents(documents)
        components = cast("list[Document]", merged.document["components"])

        self.assertEqual(merged.modules, 3)
        self.assertEqual(merged.others, 3)
        self.assertTrue(
            set(variants).issubset({component["bom-ref"] for component in components})
        )
