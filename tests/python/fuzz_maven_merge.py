# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz checked Maven module BOM loading and synthetic-root merging."""

from __future__ import annotations

import io
import sys
import tempfile
from collections.abc import Callable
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
    _TOOL_COMPONENT_ROOT,
    _TOOL_SERVICE_ROOT,
    _TOOL_NESTED_SERVICE_ROOT,
    _ROOT_MODULE,
    _ROOT_EDGE,
    _NESTED_COMPONENT,
    _NESTED_METADATA_COMPONENT,
    _DUPLICATE_METADATA_COMPONENT,
    _DUPLICATE_NESTED_COMPONENT,
    _PEDIGREE_ROOT,
    _DUPLICATE_PEDIGREE_COMPONENT,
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


def check_document(document: object) -> None:
    """Check uniqueness across root/components and dependency sources."""
    if not isinstance(document, dict):
        raise AssertionError("merge did not return a document object")
    document = cast("dict[str, object]", document)
    raw_metadata = document.get("metadata")
    if not isinstance(raw_metadata, dict):
        raise AssertionError("merged document has no metadata object")
    metadata = cast("dict[str, object]", raw_metadata)
    raw_root = metadata.get("component")
    if not isinstance(raw_root, dict):
        raise AssertionError("merged document has no root bom-ref")
    root = cast("dict[str, object]", raw_root)
    if type(root.get("bom-ref")) is not str:
        raise AssertionError("merged document has no root bom-ref")
    raw_components = document.get("components")
    if not isinstance(raw_components, list):
        raise AssertionError("merged document has no components list")

    refs: list[object] = []

    def collect_component_refs(component: dict[str, object]) -> None:
        pending = [component]
        while pending:
            current = pending.pop()
            if "bom-ref" in current:
                refs.append(current["bom-ref"])
            nested = current.get("components", [])
            if not isinstance(nested, list):
                raise AssertionError("nested components is not a list")
            for child in cast("list[object]", nested):
                if not isinstance(child, dict):
                    raise AssertionError("nested component is not an object")
                pending.append(cast("dict[str, object]", child))
            raw_pedigree = current.get("pedigree", {})
            if not isinstance(raw_pedigree, dict):
                raise AssertionError("component pedigree is not an object")
            pedigree = cast("dict[str, object]", raw_pedigree)
            for field in ("ancestors", "descendants", "variants"):
                related_components = pedigree.get(field, [])
                if not isinstance(related_components, list):
                    raise AssertionError(f"pedigree {field} is not a list")
                for related in cast("list[object]", related_components):
                    if not isinstance(related, dict):
                        raise AssertionError(f"pedigree {field} entry is not an object")
                    pending.append(cast("dict[str, object]", related))

    def collect_service_refs(service: dict[str, object]) -> None:
        pending = [service]
        while pending:
            current = pending.pop()
            if "bom-ref" in current:
                refs.append(current["bom-ref"])
            nested = current.get("services", [])
            if not isinstance(nested, list):
                raise AssertionError("nested tool services is not a list")
            for child in cast("list[object]", nested):
                if not isinstance(child, dict):
                    raise AssertionError("nested tool service is not an object")
                pending.append(cast("dict[str, object]", child))

    collect_component_refs(root)
    for raw_component in cast("list[object]", raw_components):
        if not isinstance(raw_component, dict):
            raise AssertionError("merged component is not an object")
        collect_component_refs(cast("dict[str, object]", raw_component))
    raw_tools = metadata.get("tools")
    if isinstance(raw_tools, dict):
        tool_data = cast("dict[str, object]", raw_tools)
        for key in ("components", "services"):
            raw_entries = tool_data.get(key, [])
            if not isinstance(raw_entries, list):
                raise AssertionError(f"tool {key} is not a list")
            for raw_entry in cast("list[object]", raw_entries):
                if not isinstance(raw_entry, dict):
                    raise AssertionError(f"tool {key} entry is not an object")
                entry = cast("dict[str, object]", raw_entry)
                if key == "components":
                    collect_component_refs(entry)
                else:
                    collect_service_refs(entry)
    require_unique_refs(refs)

    raw_dependencies = document.get("dependencies")
    if not isinstance(raw_dependencies, list):
        raise AssertionError("merged document has no dependencies list")
    dependencies = cast("list[object]", raw_dependencies)
    dependency_refs: list[object] = []
    for raw_dependency in dependencies:
        if not isinstance(raw_dependency, dict):
            raise AssertionError("merged dependency is not an object")
        dependency = cast("dict[str, object]", raw_dependency)
        dependency_refs.append(dependency.get("ref"))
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
        check_document(merged.document)
        return

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "bom.json"
        _ = path.write_bytes(data)
        try:
            module, _output = capture_output(lambda: load(str(path), "module/bom.json"))
        except MergeError as error:
            if data == _VALID:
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
