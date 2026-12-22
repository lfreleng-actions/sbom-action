# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Validate CycloneDX references in Maven BOMs."""

from __future__ import annotations

from collections.abc import Iterable
from typing import cast

MAX_BOM_NODES = 1_000_000


class MergeError(Exception):
    """A reason the merge cannot produce a document."""


def as_list(value: object, name: str, where: str) -> list[object]:
    """Return ``value`` when it is a list, or fail."""
    if not isinstance(value, list):
        raise MergeError(f"{where}: {name} is not a list.")
    return cast("list[object]", value)


def as_object(value: object, name: str, where: str) -> dict[str, object]:
    """Return ``value`` when it is a mapping, or fail."""
    if not isinstance(value, dict):
        raise MergeError(f"{where}: {name} is not an object.")
    return cast("dict[str, object]", value)


def as_ref(value: object, name: str, where: str) -> str:
    """Return ``value`` when it is a non-empty string, or fail."""
    if not isinstance(value, str) or not value:
        raise MergeError(f"{where}: {name} is not a non-empty string.")
    return value


def check_module_ref(ref: str, name: str, where: str) -> None:
    """Keep module BOM references out of the synthetic root namespace."""
    if ref.startswith("reactor:"):
        raise MergeError(f"{where}: {name} uses the reserved reactor: namespace.")


def check_retained_ref(value: object, name: str, where: str, seen: set[str]) -> None:
    """Validate a retained reference against the reserved namespace and BOM."""
    ref = as_ref(value, name, where)
    check_module_ref(ref, name, where)
    if ref in seen:
        raise MergeError(f"{where}: duplicate {name} {ref!r}.")
    seen.add(ref)


def check_bom_refs(
    value: object,
    where: str,
    seen: set[str],
    max_nodes: int = MAX_BOM_NODES,
) -> None:
    """Validate every bom-ref definition in a BOM tree."""
    pending = [value]
    scheduled = 1
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            object_data = cast("dict[str, object]", current)
            if "bom-ref" in object_data:
                check_retained_ref(object_data["bom-ref"], "bom-ref", where, seen)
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
            raise MergeError(
                f"{where}: reference validation exceeded the {max_nodes}-node limit."
            )
        pending.extend(children)
