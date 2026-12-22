# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz checked Maven module BOM loading and synthetic-root merging."""

from __future__ import annotations

import io
import json
import sys
import tempfile
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager, redirect_stdout
from pathlib import Path
from typing import Protocol, cast


class AtherisApi(Protocol):
    """The small Atheris surface used by the entry point."""

    def instrument_imports(self) -> AbstractContextManager[None]: ...

    def Setup(
        self, arguments: list[str], callback: Callable[[bytes], None]
    ) -> list[str]: ...

    def Fuzz(self) -> int: ...


_VALID = (
    b'{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":'
    b'{"type":"library","bom-ref":"pkg:maven/example/api@1","name":"api"}},'
    b'"components":[{"type":"library","bom-ref":"pkg:maven/example/lib@1",'
    b'"name":"lib"}],"dependencies":[{"ref":"pkg:maven/example/api@1",'
    b'"dependsOn":["pkg:maven/example/lib@1"]},{"ref":"pkg:maven/example/lib@1",'
    b'"dependsOn":[]}]}'
)
_BOUNDARY_BOM = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": "pkg:maven/example/api@1",
                "name": "api",
                "properties": [
                    {"name": f"property-{index}", "value": "value"}
                    for index in range(33_329)
                ],
            }
        },
        "components": [],
        "dependencies": [],
    },
    separators=(",", ":"),
).encode("utf-8")
_TOOL_COMPONENT_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"components":[{"type":"application",'
    + b'"name":"generator","bom-ref":"reactor:reactor"}]},"component":',
    1,
)
_TOOL_SERVICE_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator",'
    + b'"bom-ref":"reactor:reactor"}]},"component":',
    1,
)
_TOOL_NESTED_SERVICE_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","services":'
    + b'[{"name":"nested","bom-ref":"reactor:reactor"}]}]},"component":',
    1,
)
_TOOL_SERVICE_PROVIDER_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","provider":'
    + b'{"name":"vendor","bom-ref":"reactor:reactor"}}]},"component":',
    1,
)
_TOOL_SERVICE_PROVIDER_CONTACT_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","provider":'
    + b'{"name":"vendor","contact":[{"name":"contact",'
    + b'"bom-ref":"reactor:reactor"}]}}]},"component":',
    1,
)
_TOOL_SERVICE_PROVIDER_DUPLICATE = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","provider":'
    + b'{"name":"vendor","bom-ref":"pkg:maven/example/api@1"}}]},'
    + b'"component":',
    1,
)
_TOOL_SERVICE_PROVIDER_CONTACT_DUPLICATE = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","provider":'
    + b'{"name":"vendor","contact":[{"name":"contact",'
    + b'"bom-ref":"pkg:maven/example/api@1"}]}}]},"component":',
    1,
)
_TOOL_SERVICE_PROVIDER_VALID = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","provider":'
    + b'{"name":"vendor","bom-ref":"pkg:maven/example/provider@1"}}]},'
    + b'"component":',
    1,
)
_ORGANIZATION_FIELDS_ROOT = (
    b'"supplier":{"name":"supplier","bom-ref":"reactor:reactor"}',
    b'"manufacturer":{"name":"manufacturer","bom-ref":"reactor:reactor"}',
    b'"supplier":{"name":"supplier","contact":'
    + b'[{"name":"contact","bom-ref":"reactor:reactor"}]}',
    b'"manufacturer":{"name":"manufacturer","contact":'
    + b'[{"name":"contact","bom-ref":"reactor:reactor"}]}',
    b'"authors":[{"name":"author","bom-ref":"reactor:reactor"}]',
)
_ORGANIZATION_FIELDS_DUPLICATE = (
    b'"supplier":{"name":"supplier","bom-ref":"pkg:maven/example/api@1"}',
    b'"manufacturer":{"name":"manufacturer","bom-ref":"pkg:maven/example/api@1"}',
    b'"supplier":{"name":"supplier","contact":'
    + b'[{"name":"contact","bom-ref":"pkg:maven/example/api@1"}]}',
    b'"manufacturer":{"name":"manufacturer","contact":'
    + b'[{"name":"contact","bom-ref":"pkg:maven/example/api@1"}]}',
    b'"authors":[{"name":"author","bom-ref":"pkg:maven/example/api@1"}]',
)
_ORGANIZATION_ROOT_SEEDS = tuple(
    _VALID.replace(
        b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
        b'"bom-ref":"pkg:maven/example/api@1","name":"api",' + fields + b"}}",
        1,
    )
    for fields in _ORGANIZATION_FIELDS_ROOT
)
_ORGANIZATION_DUPLICATE_SEEDS = tuple(
    _VALID.replace(
        b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
        b'"bom-ref":"pkg:maven/example/api@1","name":"api",' + fields + b"}}",
        1,
    )
    for fields in _ORGANIZATION_FIELDS_DUPLICATE
)
_ROOT_MODULE = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1"', b'"bom-ref":"reactor:reactor"', 1
)
_ROOT_EDGE = _VALID.replace(
    b'"ref":"pkg:maven/example/api@1"', b'"ref":"reactor:reactor"', 1
)
_NESTED_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib"',
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib","components":'
    + b'[{"type":"library","bom-ref":"reactor:reactor"}]',
    1,
)
_NESTED_METADATA_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","components":'
    + b'[{"type":"library","bom-ref":"reactor:reactor"}]}}',
    1,
)
_DUPLICATE_METADATA_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","components":'
    + b'[{"type":"library","bom-ref":"pkg:maven/example/api@1"}]}}',
    1,
)
_COMPONENT_DATA_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","data":'
    + b'[{"bom-ref":"reactor:reactor"}]}}',
    1,
)
_DUPLICATE_COMPONENT_DATA = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","data":'
    + b'[{"bom-ref":"pkg:maven/example/api@1"}]}}',
    1,
)
_COMPONENT_MODEL_CARD_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","modelCard":'
    + b'{"bom-ref":"reactor:reactor"}}}',
    1,
)
_DUPLICATE_COMPONENT_MODEL_CARD = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","modelCard":'
    + b'{"bom-ref":"pkg:maven/example/api@1"}}}',
    1,
)
_COMPONENT_MODEL_CARD_DATASET_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","modelCard":'
    + b'{"modelParameters":{"datasets":[{"type":"dataset",'
    + b'"name":"training","bom-ref":"reactor:reactor"}]}}}}',
    1,
)
_DUPLICATE_COMPONENT_MODEL_CARD_DATASET = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","modelCard":'
    + b'{"modelParameters":{"datasets":[{"type":"dataset",'
    + b'"name":"training","bom-ref":"pkg:maven/example/api@1"}]}}}}',
    1,
)
_DUPLICATE_NESTED_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib"',
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib","components":'
    + b'[{"type":"library","bom-ref":"pkg:maven/example/lib@1"}]',
    1,
)
_PEDIGREE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","pedigree":'
    + b'{"ancestors":[{"type":"library","bom-ref":"reactor:reactor"}]}}}',
    1,
)
_DUPLICATE_PEDIGREE_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","pedigree":'
    + b'{"variants":[{"type":"library","bom-ref":"pkg:maven/example/api@1"}]}}}',
    1,
)
_MODULE_LICENSE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","licenses":'
    + b'[{"license":{"id":"MIT","bom-ref":"reactor:reactor"}}]}}',
    1,
)
_COMPONENT_LICENSE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib"',
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib","licenses":'
    + b'[{"license":{"id":"MIT","bom-ref":"reactor:reactor"}}]',
    1,
)
_DUPLICATE_LICENSE_COMPONENT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib"',
    b'"bom-ref":"pkg:maven/example/lib@1","name":"lib","licenses":'
    + b'[{"license":{"id":"MIT","bom-ref":"pkg:maven/example/api@1"}}]',
    1,
)
_MODULE_EXPRESSION_LICENSE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","licenses":'
    + b'[{"expression":"MIT","bom-ref":"reactor:reactor"}]}}',
    1,
)
_DUPLICATE_EXPRESSION_LICENSE = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","licenses":'
    + b'[{"expression":"MIT","bom-ref":"pkg:maven/example/api@1"}]}}',
    1,
)
_EVIDENCE_OCCURRENCE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","evidence":'
    + b'{"occurrences":[{"bom-ref":"reactor:reactor",'
    + b'"location":"src/Main.java"}]}}}',
    1,
)
_DUPLICATE_EVIDENCE_OCCURRENCE = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","evidence":'
    + b'{"occurrences":[{"bom-ref":"pkg:maven/example/api@1",'
    + b'"location":"src/Main.java"}]}}}',
    1,
)
_EVIDENCE_LICENSE_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","evidence":'
    + b'{"licenses":[{"license":{"id":"MIT",'
    + b'"bom-ref":"reactor:reactor"}}]}}}',
    1,
)
_DUPLICATE_EVIDENCE_EXPRESSION_LICENSE = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","evidence":'
    + b'{"licenses":[{"expression":"MIT",'
    + b'"bom-ref":"pkg:maven/example/api@1"}]}}}',
    1,
)
_TOOL_SERVICE_LICENSE_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","licenses":'
    + b'[{"license":{"id":"MIT","bom-ref":"reactor:reactor"}}]}]},'
    + b'"component":',
    1,
)
_NESTED_TOOL_SERVICE_LICENSE_ROOT = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","services":'
    + b'[{"name":"nested","licenses":[{"license":{"id":"MIT",'
    + b'"bom-ref":"reactor:reactor"}}]}]}]},"component":',
    1,
)
_ORGANIZATION_ADDRESS_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","supplier":'
    + b'{"name":"vendor","address":{"bom-ref":"reactor:reactor"}}}}',
    1,
)
_LICENSE_PARTY_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","licenses":'
    + b'[{"license":{"id":"MIT","licensing":{"licensor":'
    + b'{"organization":{"name":"vendor","bom-ref":"reactor:reactor"}}}}}]}}',
    1,
)
_GOVERNANCE_PARTIES_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","data":[{"governance":'
    + b'{"owners":[{"organization":{"bom-ref":"reactor:reactor"}}],'
    + b'"stewards":[{"contact":{"bom-ref":"reactor:reactor"}}],'
    + b'"custodians":[{"organization":{"bom-ref":"reactor:reactor"}}]}}]}}',
    1,
)
_ENERGY_PROVIDER_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","modelCard":'
    + b'{"considerations":{"environmentalConsiderations":'
    + b'{"energyConsumptions":[{"energyProviders":[{"bom-ref":'
    + b'"reactor:reactor","organization":{"bom-ref":"reactor:reactor"}}]}]}}}}}',
    1,
)
_ARBITRARY_EXTENSION_ROOT = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1","name":"api"}}',
    b'"bom-ref":"pkg:maven/example/api@1","name":"api","futureExtension":'
    + b'{"newObjectType":{"items":[{"payload":{"bom-ref":'
    + b'"reactor:reactor"}}]}}}}',
    1,
)
_DUPLICATE_NESTED_TOOL_SERVICE_LICENSE = _VALID.replace(
    b'"metadata":{"component":',
    b'"metadata":{"tools":{"services":[{"name":"generator","services":'
    + b'[{"name":"nested","bom-ref":"pkg:maven/example/service@1",'
    + b'"licenses":[{"license":{"id":"MIT",'
    + b'"bom-ref":"pkg:maven/example/service@1"}}]}]}]},"component":',
    1,
)
_MULTI_BOM = (
    b'{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":'
    b'{"type":"library","bom-ref":"pkg:maven/example/api@1"}},'
    b'"components":[{"type":"library","bom-ref":"pkg:maven/example/first@1",'
    b'"components":[{"type":"library","bom-ref":"pkg:maven/example/shared@1"}]}],'
    b'"dependencies":[]}\0'
    b'{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":'
    b'{"type":"library","bom-ref":"pkg:maven/example/impl@1"}},'
    b'"components":[{"type":"library","bom-ref":"pkg:maven/example/second@1",'
    b'"components":[{"type":"library","bom-ref":"pkg:maven/example/shared@1"}]}],'
    b'"dependencies":[]}'
)
_MULTI_VALID = _MULTI_BOM.replace(
    b'"bom-ref":"pkg:maven/example/shared@1"}]}],"dependencies":[]}',
    b'"bom-ref":"pkg:maven/example/other-shared@1"}]}],"dependencies":[]}',
    1,
)

SEEDS = (
    _VALID,
    _BOUNDARY_BOM,
    _TOOL_COMPONENT_ROOT,
    _TOOL_SERVICE_ROOT,
    _TOOL_NESTED_SERVICE_ROOT,
    _TOOL_SERVICE_PROVIDER_ROOT,
    _TOOL_SERVICE_PROVIDER_CONTACT_ROOT,
    _TOOL_SERVICE_PROVIDER_DUPLICATE,
    _TOOL_SERVICE_PROVIDER_CONTACT_DUPLICATE,
    _TOOL_SERVICE_PROVIDER_VALID,
    _ORGANIZATION_ADDRESS_ROOT,
    _LICENSE_PARTY_ROOT,
    _GOVERNANCE_PARTIES_ROOT,
    _ENERGY_PROVIDER_ROOT,
    _ARBITRARY_EXTENSION_ROOT,
    *_ORGANIZATION_ROOT_SEEDS,
    *_ORGANIZATION_DUPLICATE_SEEDS,
    _ROOT_MODULE,
    _ROOT_EDGE,
    _NESTED_COMPONENT,
    _NESTED_METADATA_COMPONENT,
    _DUPLICATE_METADATA_COMPONENT,
    _COMPONENT_DATA_ROOT,
    _DUPLICATE_COMPONENT_DATA,
    _COMPONENT_MODEL_CARD_ROOT,
    _DUPLICATE_COMPONENT_MODEL_CARD,
    _COMPONENT_MODEL_CARD_DATASET_ROOT,
    _DUPLICATE_COMPONENT_MODEL_CARD_DATASET,
    _DUPLICATE_NESTED_COMPONENT,
    _PEDIGREE_ROOT,
    _DUPLICATE_PEDIGREE_COMPONENT,
    _MODULE_LICENSE_ROOT,
    _COMPONENT_LICENSE_ROOT,
    _DUPLICATE_LICENSE_COMPONENT,
    _MODULE_EXPRESSION_LICENSE_ROOT,
    _DUPLICATE_EXPRESSION_LICENSE,
    _EVIDENCE_OCCURRENCE_ROOT,
    _DUPLICATE_EVIDENCE_OCCURRENCE,
    _EVIDENCE_LICENSE_ROOT,
    _DUPLICATE_EVIDENCE_EXPRESSION_LICENSE,
    _TOOL_SERVICE_LICENSE_ROOT,
    _NESTED_TOOL_SERVICE_LICENSE_ROOT,
    _DUPLICATE_NESTED_TOOL_SERVICE_LICENSE,
    _MULTI_BOM,
    _MULTI_VALID,
    b'{"bomFormat":"CycloneDX","specVersion":"1.6"}',
    b"{invalid json",
)


def capture_output(function: Callable[[], object]) -> tuple[object, bytes]:
    """Capture production output through a strict UTF-8 stream."""
    output = io.BytesIO()
    stream = io.TextIOWrapper(output, encoding="utf-8", errors="strict")
    try:
        with redirect_stdout(stream):
            value = function()
        stream.flush()
        return value, output.getvalue()
    finally:
        _ = stream.detach()


def require_unique_refs(values: list[object]) -> None:
    """Require reference values to be strings and unique."""
    if any(type(value) is not str for value in values):
        raise AssertionError("a merged reference is not a string")
    refs = [value for value in values if isinstance(value, str)]
    if len(refs) != len(set(refs)):
        raise AssertionError("a merged reference is duplicated")


MAX_ORACLE_NODES = 1_000_000


def collect_bom_refs(value: object, max_nodes: int = MAX_ORACLE_NODES) -> list[object]:
    """Independently collect bom-ref definitions from a JSON tree."""
    references: list[object] = []
    pending = [value]
    scheduled = 1
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            object_data = cast("dict[str, object]", current)
            if "bom-ref" in object_data:
                references.append(object_data["bom-ref"])
            child_count = len(object_data)
            children: Iterable[object] = object_data.values()
        elif isinstance(current, list):
            list_items = cast("list[object]", current)
            child_count = len(list_items)
            children = list_items
        else:
            continue
        scheduled += child_count
        if scheduled > max_nodes:
            raise AssertionError("the oracle input exceeds its node budget")
        pending.extend(children)
    return references


def check_document(document: object, module_count: int = 1) -> None:
    """Check retained bom-ref definitions and dependency references."""
    if not isinstance(document, dict):
        raise AssertionError("merge did not return a document object")
    document_data = cast("dict[str, object]", document)
    metadata = document_data.get("metadata")
    if not isinstance(metadata, dict):
        raise AssertionError("merged document has no metadata object")
    metadata_data = cast("dict[str, object]", metadata)
    root = metadata_data.get("component")
    if not isinstance(root, dict):
        raise AssertionError("merged document has no root bom-ref")
    root_ref = cast("dict[str, object]", root).get("bom-ref")
    if type(root_ref) is not str:
        raise AssertionError("merged document has no root bom-ref")
    components = document_data.get("components")
    if not isinstance(components, list):
        raise AssertionError("merged document has no components list")
    for component in cast("list[object]", components):
        if not isinstance(component, dict):
            raise AssertionError("merged component is not an object")

    references = collect_bom_refs(document_data, MAX_ORACLE_NODES * 3 * module_count)
    require_unique_refs(references)
    if any(
        isinstance(reference, str)
        and reference.startswith("reactor:")
        and reference != root_ref
        for reference in references
    ):
        raise AssertionError("a merged component uses the reserved reactor: namespace")

    dependencies = document_data.get("dependencies")
    if not isinstance(dependencies, list):
        raise AssertionError("merged document has no dependencies list")
    dependency_refs: list[object] = []
    for raw_dependency in cast("list[object]", dependencies):
        if not isinstance(raw_dependency, dict):
            raise AssertionError("merged dependency is not an object")
        dependency_refs.append(cast("dict[str, object]", raw_dependency).get("ref"))
    require_unique_refs(dependency_refs)


def check_input(data: bytes) -> None:
    """Check that each accepted module BOM merges into a consistent graph."""
    from scripts.maven_merge import Merged, ModuleBom, load, merge
    from scripts.maven_refs import MergeError

    def load_module(path: Path) -> object:
        module, _output = capture_output(lambda: load(str(path), path.name))
        return module

    if b"\0" in data:
        first_data, second_data = data.split(b"\0", 1)
        known_valid_pair = data == _MULTI_BOM
        known_valid_nonconflicting_pair = data == _MULTI_VALID
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / "first.json", Path(directory) / "second.json"]
            _ = paths[0].write_bytes(first_data)
            _ = paths[1].write_bytes(second_data)
            try:
                modules = [load_module(path) for path in paths]
            except MergeError as error:
                if known_valid_pair or known_valid_nonconflicting_pair:
                    raise AssertionError(
                        "known-valid module BOM was rejected"
                    ) from error
                return
            if any(not isinstance(module, ModuleBom) for module in modules):
                raise AssertionError("load returned an invalid module BOM")
            try:
                merged, _output = capture_output(
                    lambda: merge(cast("list[ModuleBom]", modules), "reactor")
                )
            except MergeError as error:
                if known_valid_pair:
                    return
                if known_valid_nonconflicting_pair:
                    raise AssertionError(
                        "non-conflicting module BOMs failed to merge"
                    ) from error
                return
        if not isinstance(merged, Merged):
            raise AssertionError("merge returned outside its documented contract")
        check_document(merged.document, len(modules))
        return

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "bom.json"
        _ = path.write_bytes(data)
        try:
            module, _output = capture_output(lambda: load(str(path), "module/bom.json"))
        except MergeError as error:
            if data in (_VALID, _BOUNDARY_BOM):
                raise AssertionError("known-valid module BOM was rejected") from error
            return
        if not isinstance(module, ModuleBom):
            raise AssertionError("load returned an invalid module BOM")
        merged, _output = capture_output(lambda: merge([module], "reactor"))
    if not isinstance(merged, Merged):
        raise AssertionError("merge returned outside its documented contract")
    check_document(merged.document)


TestOneInput = check_input


def main() -> None:
    """Start libFuzzer, adding the embedded seeds unless files were named."""
    repository = str(Path(__file__).resolve().parents[2])
    if repository not in sys.path:
        sys.path.insert(0, repository)

    import atheris  # pyright: ignore[reportMissingModuleSource]

    atheris = cast("AtherisApi", atheris)  # pyright: ignore[reportInvalidCast]
    with atheris.instrument_imports():
        from scripts import maven_merge

        _ = maven_merge

    with tempfile.TemporaryDirectory() as directory:
        seed_dir = Path(directory)
        for index, seed in enumerate(SEEDS):
            _ = (seed_dir / str(index)).write_bytes(seed)
        arguments = list(sys.argv)
        if not any(Path(argument).is_file() for argument in arguments[1:]):
            arguments.append(str(seed_dir))
        _ = atheris.Setup(arguments, TestOneInput)
        _ = atheris.Fuzz()


if __name__ == "__main__":
    main()
