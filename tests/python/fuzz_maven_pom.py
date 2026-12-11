# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz Maven POM parsing and document-type refusal."""

from __future__ import annotations

import io
import sys
import tempfile
from collections.abc import Callable
from contextlib import AbstractContextManager, redirect_stdout
from pathlib import Path
from typing import Protocol, cast
from xml.parsers import expat


class AtherisApi(Protocol):
    """The small Atheris surface used by the entry point."""

    def instrument_imports(self) -> AbstractContextManager[None]: ...

    def Setup(
        self, arguments: list[str], callback: Callable[[bytes], None]
    ) -> list[str]: ...

    def Fuzz(self) -> int: ...


_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "maven"
POM_SEEDS = (
    (_FIXTURE_DIR / "pom-4.0.0.xml").read_bytes(),
    b"<project><parent><artifactId>p</artifactId></parent><packaging>jar</packaging></project>",
    b"<project><parent><artifactId>p</artifactId><relativePath/></parent></project>",
    (_FIXTURE_DIR / "pom-4.1.0.xml").read_bytes(),
    b"<project>",
    b"<!DOCTYPE project><project/>",
    b'\xef\xbb\xbf<?xml version="1.0"?><!DOCTYPE project><project/>',
    (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE project [<!ENTITY x "jar">]>'
        "<project><packaging>&x;</packaging></project>"
    ).encode("utf-16"),
    b'<?xml version="1.0" encoding="NO-SUCH-ENCODING"?><project/>',
    b'<?xml version="1.0" encoding="UTF-7"?><project/>',
)
VALID_POM_SEEDS = frozenset(POM_SEEDS[:2])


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


def has_declaration(content: bytes) -> bool:
    """Independently ask Expat whether content declares a doctype or entity."""
    found = False
    parser = expat.ParserCreate()

    def declared(*_arguments: object) -> None:
        nonlocal found
        found = True

    parser.StartDoctypeDeclHandler = declared
    parser.EntityDeclHandler = declared
    try:
        _ = parser.Parse(content, True)
    except (expat.ExpatError, LookupError, ValueError):
        return found
    return found


def require_refused(
    should_refuse: bool, refused: bool, should_succeed: bool = False
) -> None:
    """Require a declaration to be refused before ElementTree sees it."""
    if should_refuse and not refused:
        raise AssertionError("document type or entity declaration was accepted")
    if should_succeed and refused:
        raise AssertionError("known-valid XML was refused")


def require_pom_outcome(
    should_refuse: bool,
    result: object,
    failed: bool,
    should_succeed: bool = False,
) -> None:
    """Require read_pom to return a Pom or its documented ReactorError."""
    from scripts.maven_discovery import Pom

    if failed:
        if should_succeed:
            raise AssertionError("known-valid POM was rejected")
        return
    if should_refuse or not isinstance(result, Pom):
        raise AssertionError("read_pom returned outside its documented contract")


def check_input(content: bytes) -> None:
    """Check both XML refusal and the public read_pom contract."""
    from scripts.maven_discovery import (
        ReactorError,
        read_pom,
        refuse_document_type,
    )

    declaration = has_declaration(content)
    should_succeed = content in VALID_POM_SEEDS
    refused = False
    try:
        _ = capture_output(lambda: refuse_document_type(content, "pom.xml"))
    except ReactorError:
        refused = True
    require_refused(declaration, refused, should_succeed)

    with tempfile.TemporaryDirectory() as directory:
        top = Path(directory)
        path = top / "pom.xml"
        _ = path.write_bytes(content)
        try:
            result, _output = capture_output(
                lambda: read_pom(str(path), str(top), True)
            )
        except ReactorError:
            require_pom_outcome(declaration, None, True, should_succeed)
        else:
            require_pom_outcome(declaration, result, False, should_succeed)


SEEDS = POM_SEEDS
TestOneInput = check_input


def main() -> None:
    """Start libFuzzer, adding the embedded seeds unless files were named."""
    repository = str(Path(__file__).resolve().parents[2])
    if repository not in sys.path:
        sys.path.insert(0, repository)

    import atheris  # pyright: ignore[reportMissingModuleSource]

    atheris = cast("AtherisApi", atheris)  # pyright: ignore[reportInvalidCast]
    with atheris.instrument_imports():
        from scripts import maven_discovery

        _ = maven_discovery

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
