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


def check_retained_ref(value: object, name: str, where: str, seen: set[str]) -> None:
    """Validate a retained reference against the reserved namespace and BOM."""
    ref = as_ref(value, name, where)
    check_module_ref(ref, name, where)
    if ref in seen:
        raise MergeError(f"{where}: duplicate {name} {ref!r}.")
    seen.add(ref)


def check_organization_refs(
    organization: object, name: str, where: str, seen: set[str]
) -> None:
    """Validate references on an organization and its contacts."""
    organization_data = as_object(organization, name, where)
    if "bom-ref" in organization_data:
        check_retained_ref(organization_data["bom-ref"], f"{name} bom-ref", where, seen)
    for raw_contact in as_list(
        organization_data.get("contact", []), f"{name} contacts", where
    ):
        contact = as_object(raw_contact, f"a {name} contact", where)
        if "bom-ref" in contact:
            check_retained_ref(
                contact["bom-ref"], f"{name} contact bom-ref", where, seen
            )


def check_license_refs(
    licenses: object,
    where: str,
    seen: set[str],
    list_name: str = "component licenses",
    choice_name: str = "a component license",
) -> None:
    """Validate references on retained license definitions."""
    for raw_choice in as_list(licenses, list_name, where):
        choice = as_object(raw_choice, choice_name, where)
        if "bom-ref" in choice:
            ref = as_ref(choice["bom-ref"], "a license choice bom-ref", where)
            check_module_ref(ref, "a license choice bom-ref", where)
            if ref in seen:
                raise MergeError(f"{where}: duplicate license bom-ref {ref!r}.")
            seen.add(ref)
        if "license" not in choice:
            continue
        license_data = as_object(choice["license"], "a license definition", where)
        if "bom-ref" not in license_data:
            continue
        ref = as_ref(license_data["bom-ref"], "a license bom-ref", where)
        check_module_ref(ref, "a license bom-ref", where)
        if ref in seen:
            raise MergeError(f"{where}: duplicate license bom-ref {ref!r}.")
        seen.add(ref)


def check_evidence_refs(evidence: object, where: str, seen: set[str]) -> None:
    """Validate references on retained evidence licenses and occurrences."""
    evidence_data = as_object(evidence, "component evidence", where)
    check_license_refs(
        evidence_data.get("licenses", []),
        where,
        seen,
        list_name="evidence licenses",
        choice_name="an evidence license",
    )
    for raw_occurrence in as_list(
        evidence_data.get("occurrences", []), "evidence occurrences", where
    ):
        occurrence = as_object(raw_occurrence, "an evidence occurrence", where)
        if "bom-ref" not in occurrence:
            continue
        ref = as_ref(occurrence["bom-ref"], "an evidence occurrence bom-ref", where)
        check_module_ref(ref, "an evidence occurrence bom-ref", where)
        if ref in seen:
            raise MergeError(f"{where}: duplicate evidence occurrence bom-ref {ref!r}.")
        seen.add(ref)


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
        for field in ("supplier", "manufacturer"):
            if field in current:
                check_organization_refs(
                    current[field], f"a component {field}", where, seen
                )
        for raw_author in as_list(
            current.get("authors", []), "component authors", where
        ):
            author = as_object(raw_author, "a component author", where)
            if "bom-ref" in author:
                check_retained_ref(
                    author["bom-ref"], "a component author bom-ref", where, seen
                )
        check_license_refs(current.get("licenses", []), where, seen)
        check_evidence_refs(current.get("evidence", {}), where, seen)
        for raw_data in as_list(current.get("data", []), "component data", where):
            data = as_object(raw_data, "a component data entry", where)
            if "bom-ref" not in data:
                continue
            ref = as_ref(data["bom-ref"], "a component data bom-ref", where)
            check_module_ref(ref, "a component data bom-ref", where)
            if ref in seen:
                raise MergeError(f"{where}: duplicate component data bom-ref {ref!r}.")
            seen.add(ref)
        model_card = as_object(
            current.get("modelCard", {}), "component modelCard", where
        )
        if "bom-ref" in model_card:
            ref = as_ref(model_card["bom-ref"], "a component modelCard bom-ref", where)
            check_module_ref(ref, "a component modelCard bom-ref", where)
            if ref in seen:
                raise MergeError(
                    f"{where}: duplicate component modelCard bom-ref {ref!r}."
                )
            seen.add(ref)
        model_parameters = as_object(
            model_card.get("modelParameters", {}),
            "component modelCard modelParameters",
            where,
        )
        for raw_dataset in as_list(
            model_parameters.get("datasets", []),
            "component modelCard datasets",
            where,
        ):
            dataset = as_object(raw_dataset, "a modelCard dataset", where)
            if "bom-ref" not in dataset:
                continue
            ref = as_ref(dataset["bom-ref"], "a modelCard dataset bom-ref", where)
            check_module_ref(ref, "a modelCard dataset bom-ref", where)
            if ref in seen:
                raise MergeError(
                    f"{where}: duplicate component modelCard dataset bom-ref {ref!r}."
                )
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
        if "provider" in service:
            check_organization_refs(
                service["provider"], "a tool service provider", where, seen
            )
        check_license_refs(service.get("licenses", []), where, seen)
        check_evidence_refs(service.get("evidence", {}), where, seen)
        pending_services.extend(
            as_object(raw_service, "a nested tool service", where)
            for raw_service in as_list(
                service.get("services", []), "nested tool services", where
            )
        )
