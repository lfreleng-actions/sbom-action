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
    _TOOL_COMPONENT_ROOT,
    _TOOL_SERVICE_ROOT,
    _TOOL_NESTED_SERVICE_ROOT,
    _TOOL_SERVICE_PROVIDER_ROOT,
    _TOOL_SERVICE_PROVIDER_CONTACT_ROOT,
    _TOOL_SERVICE_PROVIDER_DUPLICATE,
    _TOOL_SERVICE_PROVIDER_CONTACT_DUPLICATE,
    _TOOL_SERVICE_PROVIDER_VALID,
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
            for field in ("supplier", "manufacturer"):
                if field not in current:
                    continue
                raw_organization = current[field]
                if not isinstance(raw_organization, dict):
                    raise AssertionError(f"component {field} is not an object")
                organization = cast("dict[str, object]", raw_organization)
                if "bom-ref" in organization:
                    refs.append(organization["bom-ref"])
                raw_contacts = organization.get("contact", [])
                if not isinstance(raw_contacts, list):
                    raise AssertionError(f"component {field} contacts is not a list")
                for raw_contact in cast("list[object]", raw_contacts):
                    if not isinstance(raw_contact, dict):
                        raise AssertionError(
                            f"component {field} contact is not an object"
                        )
                    contact = cast("dict[str, object]", raw_contact)
                    if "bom-ref" in contact:
                        refs.append(contact["bom-ref"])
            raw_authors = current.get("authors", [])
            if not isinstance(raw_authors, list):
                raise AssertionError("component authors is not a list")
            for raw_author in cast("list[object]", raw_authors):
                if not isinstance(raw_author, dict):
                    raise AssertionError("component author is not an object")
                author = cast("dict[str, object]", raw_author)
                if "bom-ref" in author:
                    refs.append(author["bom-ref"])
            raw_data = current.get("data", [])
            if not isinstance(raw_data, list):
                raise AssertionError("component data is not a list")
            for raw_entry in cast("list[object]", raw_data):
                if not isinstance(raw_entry, dict):
                    raise AssertionError("component data entry is not an object")
                data_entry = cast("dict[str, object]", raw_entry)
                if "bom-ref" in data_entry:
                    refs.append(data_entry["bom-ref"])
            raw_model_card = current.get("modelCard", {})
            if not isinstance(raw_model_card, dict):
                raise AssertionError("component modelCard is not an object")
            model_card = cast("dict[str, object]", raw_model_card)
            if "bom-ref" in model_card:
                refs.append(model_card["bom-ref"])
            raw_model_parameters = model_card.get("modelParameters", {})
            if not isinstance(raw_model_parameters, dict):
                raise AssertionError(
                    "component modelCard modelParameters is not an object"
                )
            model_parameters = cast("dict[str, object]", raw_model_parameters)
            raw_datasets = model_parameters.get("datasets", [])
            if not isinstance(raw_datasets, list):
                raise AssertionError("component modelCard datasets is not a list")
            for raw_dataset in cast("list[object]", raw_datasets):
                if not isinstance(raw_dataset, dict):
                    raise AssertionError("component modelCard dataset is not an object")
                dataset = cast("dict[str, object]", raw_dataset)
                if "bom-ref" in dataset:
                    refs.append(dataset["bom-ref"])
            collect_evidence_refs(current)
            raw_licenses = current.get("licenses", [])
            if not isinstance(raw_licenses, list):
                raise AssertionError("component licenses is not a list")
            for raw_choice in cast("list[object]", raw_licenses):
                if not isinstance(raw_choice, dict):
                    raise AssertionError("component license is not an object")
                choice = cast("dict[str, object]", raw_choice)
                if "bom-ref" in choice:
                    refs.append(choice["bom-ref"])
                raw_license = choice.get("license")
                if raw_license is not None:
                    if not isinstance(raw_license, dict):
                        raise AssertionError("license definition is not an object")
                    license_data = cast("dict[str, object]", raw_license)
                    if "bom-ref" in license_data:
                        refs.append(license_data["bom-ref"])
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

    def collect_evidence_refs(current: dict[str, object]) -> None:
        raw_evidence = current.get("evidence", {})
        if not isinstance(raw_evidence, dict):
            raise AssertionError("component evidence is not an object")
        evidence = cast("dict[str, object]", raw_evidence)
        raw_licenses = evidence.get("licenses", [])
        if not isinstance(raw_licenses, list):
            raise AssertionError("evidence licenses is not a list")
        for raw_choice in cast("list[object]", raw_licenses):
            if not isinstance(raw_choice, dict):
                raise AssertionError("evidence license is not an object")
            choice = cast("dict[str, object]", raw_choice)
            if "bom-ref" in choice:
                refs.append(choice["bom-ref"])
            raw_license = choice.get("license")
            if raw_license is not None:
                if not isinstance(raw_license, dict):
                    raise AssertionError("evidence license definition is not an object")
                license_data = cast("dict[str, object]", raw_license)
                if "bom-ref" in license_data:
                    refs.append(license_data["bom-ref"])
        occurrences = evidence.get("occurrences", [])
        if not isinstance(occurrences, list):
            raise AssertionError("evidence occurrences is not a list")
        for raw_occurrence in cast("list[object]", occurrences):
            if not isinstance(raw_occurrence, dict):
                raise AssertionError("evidence occurrence is not an object")
            occurrence = cast("dict[str, object]", raw_occurrence)
            if "bom-ref" in occurrence:
                refs.append(occurrence["bom-ref"])

    def collect_service_refs(service: dict[str, object]) -> None:
        pending = [service]
        while pending:
            current = pending.pop()
            if "bom-ref" in current:
                refs.append(current["bom-ref"])
            if "provider" in current:
                raw_provider = current["provider"]
                if not isinstance(raw_provider, dict):
                    raise AssertionError("tool service provider is not an object")
                provider = cast("dict[str, object]", raw_provider)
                if "bom-ref" in provider:
                    refs.append(provider["bom-ref"])
                raw_contacts = provider.get("contact", [])
                if not isinstance(raw_contacts, list):
                    raise AssertionError("tool service provider contacts is not a list")
                for raw_contact in cast("list[object]", raw_contacts):
                    if not isinstance(raw_contact, dict):
                        raise AssertionError(
                            "tool service provider contact is not an object"
                        )
                    contact = cast("dict[str, object]", raw_contact)
                    if "bom-ref" in contact:
                        refs.append(contact["bom-ref"])
            collect_evidence_refs(current)
            raw_licenses = current.get("licenses", [])
            if not isinstance(raw_licenses, list):
                raise AssertionError("tool service licenses is not a list")
            for raw_choice in cast("list[object]", raw_licenses):
                if not isinstance(raw_choice, dict):
                    raise AssertionError("tool service license is not an object")
                choice = cast("dict[str, object]", raw_choice)
                if "bom-ref" in choice:
                    refs.append(choice["bom-ref"])
                raw_license = choice.get("license")
                if raw_license is not None:
                    if not isinstance(raw_license, dict):
                        raise AssertionError("license definition is not an object")
                    license_data = cast("dict[str, object]", raw_license)
                    if "bom-ref" in license_data:
                        refs.append(license_data["bom-ref"])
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
    root_ref = cast("str", root["bom-ref"])
    if any(
        isinstance(ref, str) and ref.startswith("reactor:") and ref != root_ref
        for ref in refs
    ):
        raise AssertionError("a merged component uses the reserved reactor: namespace")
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
