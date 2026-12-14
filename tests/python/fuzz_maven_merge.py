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
_ROOT_MODULE = _VALID.replace(
    b'"bom-ref":"pkg:maven/example/api@1"', b'"bom-ref":"reactor:reactor"', 1
)
_ROOT_EDGE = _VALID.replace(
    b'"ref":"pkg:maven/example/api@1"', b'"ref":"reactor:reactor"', 1
)

SEEDS = (
    _VALID,
    _ROOT_MODULE,
    _ROOT_EDGE,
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
    components = cast("list[object]", raw_components)
    refs: list[object] = [root["bom-ref"]]
    for raw_component in components:
        if not isinstance(raw_component, dict):
            raise AssertionError("merged component is not an object")
        component = cast("dict[str, object]", raw_component)
        if "bom-ref" in component:
            refs.append(component["bom-ref"])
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
    from scripts.maven_merge import Merged, MergeError, ModuleBom, load, merge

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
