# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Merge the metadata.tools of module BOMs, for maven_merge.

maven_merge runs on the standard library alone, so this module does too.
"""

from __future__ import annotations

import json
from typing import cast


def tool_component(tool: object) -> object:
    """Recast a deprecated metadata.tools list entry as a component.

    The fields map as cyclonedx-python-lib maps them between the two
    shapes, the vendor becoming the group.
    """
    if not isinstance(tool, dict):
        return tool
    entry = cast("dict[str, object]", tool)
    component: dict[str, object] = {"type": "application"}
    if "vendor" in entry:
        component["group"] = entry["vendor"]
    component["name"] = entry.get("name", "")
    for key in ("version", "hashes", "externalReferences"):
        if key in entry:
            component[key] = entry[key]
    return component


def wrapped_tools(tools: object) -> dict[str, object]:
    """Return metadata.tools in the 1.5 shape, whichever shape it has."""
    if isinstance(tools, list):
        listed = cast("list[object]", tools)
        return {"components": [tool_component(tool) for tool in listed]}
    return cast("dict[str, object]", tools) if isinstance(tools, dict) else {}


def merge_tools(tools: list[object]) -> object:
    """Carry metadata.tools over from every module BOM, once each.

    ``tools`` holds each BOM's metadata.tools, in the merge's order.

    CycloneDX 1.4 lists tools directly; 1.5 on wraps them in
    'components' and 'services', and still accepts the deprecated list.
    The wrapped shape wins when any BOM carries it, whichever BOM comes
    first, and a list another BOM carries joins it as components, so
    the generator a classifier looks for is never dropped.
    """
    if not any(isinstance(entry, dict) for entry in tools):
        listed: list[object] = []
        for entry in tools:
            if isinstance(entry, list):
                listed.extend(cast("list[object]", entry))
        return unique(listed)
    merged: dict[str, object] = {}
    for entry in tools:
        for key, value in wrapped_tools(entry).items():
            kept = merged.get(key)
            if isinstance(value, list) and isinstance(kept, list):
                joined = [*cast("list[object]", kept), *cast("list[object]", value)]
                merged[key] = unique(joined)
            elif key not in merged:
                merged[key] = cast("object", value)
    return merged


def unique(entries: list[object]) -> list[object]:
    """Drop repeated entries, keeping the first of each."""
    keyed = {json.dumps(entry, sort_keys=True): entry for entry in entries}
    return list(keyed.values())
