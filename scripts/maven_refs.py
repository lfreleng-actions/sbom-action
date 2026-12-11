# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Validate component, tool, and dependency references in Maven BOMs."""

from __future__ import annotations

from typing import cast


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


def check_component_refs(
    component: dict[str, object], where: str, seen: set[str]
) -> None:
    """Validate references throughout one component tree."""
    pending = [component]
    while pending:
        current = pending.pop()
        if "bom-ref" in current:
            ref = as_ref(current["bom-ref"], "a component bom-ref", where)
            check_module_ref(ref, "a component bom-ref", where)
            if ref in seen:
                raise MergeError(f"{where}: duplicate component bom-ref {ref!r}.")
            seen.add(ref)
        children = as_list(current.get("components", []), "nested components", where)
        for raw_child in children:
            child = as_object(raw_child, "a nested component", where)
            pending.append(child)
        pedigree = as_object(current.get("pedigree", {}), "component pedigree", where)
        for field in ("ancestors", "descendants", "variants"):
            related_components = as_list(
                pedigree.get(field, []), f"pedigree {field}", where
            )
            for raw_related in related_components:
                related = as_object(raw_related, f"a pedigree {field} entry", where)
                pending.append(related)


def check_tool_refs(tools: object, where: str, seen: set[str]) -> None:
    """Validate references in tool components and services."""
    if not isinstance(tools, dict):
        return
    tool_data = cast("dict[str, object]", tools)
    for raw_component in as_list(
        tool_data.get("components", []), "tool components", where
    ):
        component = as_object(raw_component, "a tool component", where)
        check_component_refs(component, where, seen)
    pending_services = [
        as_object(raw_service, "a tool service", where)
        for raw_service in as_list(
            tool_data.get("services", []), "tool services", where
        )
    ]
    while pending_services:
        service = pending_services.pop()
        if "bom-ref" in service:
            ref = as_ref(service["bom-ref"], "a tool service bom-ref", where)
            check_module_ref(ref, "a tool service bom-ref", where)
            if ref in seen:
                raise MergeError(f"{where}: duplicate tool service bom-ref {ref!r}.")
            seen.add(ref)
        pending_services.extend(
            as_object(raw_service, "a nested tool service", where)
            for raw_service in as_list(
                service.get("services", []), "nested tool services", where
            )
        )
