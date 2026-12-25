"""CycloneDX 1.6 bill of materials of a snapshot. See docs/specs/cyclonedx-bom.md."""

import json
import uuid
from enum import Enum
from typing import Any

from wardscape import __version__
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import Node
from wardscape.model.snapshot import Snapshot
from wardscape.reporting.text import sanitize

_COMPONENT_TYPES = {
    "ai_application": "application",
    "agent": "application",
    "model_deployment": "machine-learning-model",
    "tool": "application",
    "knowledge_source": "data",
    "data_store": "data",
    "agent_memory": "data",
}
_SERVICE_KIND = "mcp_server"
# Fixed namespace, so that the same snapshot always gets the same serial number.
_NAMESPACE = uuid.UUID("6f1d2c3a-5b7e-4c1a-9d3e-0a1b2c3d4e5f")
_NOT_ATTRIBUTES = frozenset({"id", "name", "kind", "provenance"})


def render_cyclonedx(snapshot: Snapshot) -> str:
    included = {node.id for node in snapshot.nodes if _included(node)}
    depends: dict[str, list[str]] = {ref: [] for ref in sorted(included)}
    for edge in snapshot.edges:
        if edge.source not in included or edge.target not in included:
            continue
        dependent, dependency = (
            (edge.target, edge.source)
            if edge.kind is EdgeKind.PROVIDES
            else (edge.source, edge.target)
        )
        depends[dependent].append(dependency)

    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:"
        + str(uuid.uuid5(_NAMESPACE, f"{snapshot.source}\n{snapshot.collected_at.isoformat()}")),
        "version": 1,
        "metadata": {
            "timestamp": snapshot.collected_at.isoformat(),
            "tools": {
                "components": [{"type": "application", "name": "wardscape", "version": __version__}]
            },
            "properties": (
                [{"name": "wardscape:collection-gaps", "value": str(len(snapshot.gaps))}]
                if snapshot.gaps
                else []
            ),
        },
        "components": [
            _element(node) for node in snapshot.nodes if node.id in included and _is_component(node)
        ],
        "services": [
            _element(node)
            for node in snapshot.nodes
            if node.id in included and not _is_component(node)
        ],
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(set(targets))} for ref, targets in depends.items()
        ],
    }
    if snapshot.gaps:
        document["compositions"] = [{"aggregate": "incomplete", "assemblies": sorted(included)}]
    return json.dumps(document, indent=2, ensure_ascii=True)


def _included(node: Node) -> bool:
    return node.kind in _COMPONENT_TYPES or node.kind == _SERVICE_KIND


def _is_component(node: Node) -> bool:
    return node.kind in _COMPONENT_TYPES


def _element(node: Node) -> dict[str, Any]:
    properties = [{"name": "wardscape:kind", "value": node.kind}]
    element: dict[str, Any] = {
        "bom-ref": node.id,
        "name": sanitize(node.name),
        "properties": properties,
    }
    if _is_component(node):
        element = {"type": _COMPONENT_TYPES[node.kind], **element}
    for attribute, value in node:
        if attribute in _NOT_ATTRIBUTES or value is None:
            continue
        text = value.value if isinstance(value, Enum) else str(value).lower()
        properties.append({"name": f"wardscape:{attribute}", "value": text})
        if node.kind == _SERVICE_KIND and attribute == "caller_authentication":
            element["authenticated"] = value
    return element
