# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz Maven version-range matching and ComparableVersion ordering."""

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


SEEDS = (
    b"[1,2)\x001.5",
    b"[1,2]\x00" + b"1" * 5000,
    ("[" + "a1" * 5000 + "]\x00" + "a1" * 5000).encode(),
    ("[" + "1-" * 5000 + "1]\x00" + "1-" * 5000 + "1").encode(),
    ("[1,2]\x00" + "١" * 5000).encode(),
    b"\xff\x80\x00\xed\xa0\x80",
)


def require_bool(value: object) -> None:
    """Check that range matching returns a bool for every input."""
    if type(value) is not bool:
        raise AssertionError("range matching did not return bool")


def require_order(forward: object, reverse: object) -> None:
    """Check that comparison returns an antisymmetric three-way order."""
    if (
        type(forward) is not int
        or type(reverse) is not int
        or forward not in (-1, 0, 1)
        or reverse != -forward
    ):
        raise AssertionError("version comparison is not antisymmetric")


def require_reflexive(result: object) -> None:
    """Check that a parsed version compares equal to itself."""
    if type(result) is not int or result != 0:
        raise AssertionError("version does not compare equal to itself")


def capture_output(function: Callable[[], None]) -> bytes:
    """Capture production output through a strict UTF-8 stream."""
    output = io.BytesIO()
    stream = io.TextIOWrapper(output, encoding="utf-8", errors="strict")
    try:
        with redirect_stdout(stream):
            function()
        stream.flush()
        return output.getvalue()
    finally:
        _ = stream.detach()


def check_input(data: bytes) -> None:
    """Exercise contains, parse and compare on arbitrary version strings."""
    from scripts.maven_version import compare, contains, parse

    raw_spec, separator, raw_version = data.partition(b"\x00")
    if not separator:
        raw_version = raw_spec
    spec = raw_spec.decode("utf-8", "surrogateescape")
    version = raw_version.decode("utf-8", "surrogateescape")

    def exercise() -> None:
        require_bool(contains(spec, version))
        parsed_version = parse(version)
        require_reflexive(compare(parsed_version, parsed_version))
        require_order(
            compare(parse(spec), parsed_version),
            compare(parsed_version, parse(spec)),
        )

    _ = capture_output(exercise)


TestOneInput = check_input


def main() -> None:
    """Start libFuzzer, adding the embedded seeds unless files were named."""
    repository = str(Path(__file__).resolve().parents[2])
    if repository not in sys.path:
        sys.path.insert(0, repository)

    import atheris  # pyright: ignore[reportMissingModuleSource]

    atheris = cast("AtherisApi", atheris)  # pyright: ignore[reportInvalidCast]
    with atheris.instrument_imports():
        from scripts import maven_version

        _ = maven_version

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
