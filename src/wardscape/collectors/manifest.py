"""Build a snapshot from a manifest that people write and review."""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any, cast

from pydantic import ValidationError

from wardscape.collectors import safe_yaml
from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    AIApplication,
    BusinessSystem,
    DataStore,
    ExternalDestination,
    ExternalInput,
    Identity,
    KnowledgeSource,
    McpServer,
    ModelDeployment,
    Node,
    Provenance,
    Tool,
    UserGroup,
)
from wardscape.model.snapshot import CollectionGap, Snapshot


@dataclass(frozen=True)
class _Link:
    """A manifest field that refers to entries in other sections."""

    kind: EdgeKind
    sections: tuple[str, ...]
    # The entry that contains the field is the target of the relationship, not its source.
    reverse: bool = False


@dataclass(frozen=True)
class _Section:
    node_type: type[Node]
    prefix: str
    links: dict[str, _Link]
    # Link fields that an entry must state. One left out could hide a risk, so it becomes a gap.
    required: frozenset[str] = frozenset()


_ROLES = _Link(
    EdgeKind.HAS_ROLE_ON,
    ("business_systems", "data_stores", "knowledge_sources", "models", "tools"),
)
# The attribute of a relationship that a manifest can state as a value next to the target's name.
_ATTRIBUTE = {
    EdgeKind.HAS_ROLE_ON: "access",
    EdgeKind.CAN_INVOKE: "approval",
    EdgeKind.DELEGATES_TO: "approval",
}
# Relationships whose list entries may be pairs such as {update-credit-terms: human}.
_PAIRED = frozenset({EdgeKind.CAN_INVOKE, EdgeKind.DELEGATES_TO})
_RUNS_AS = _Link(EdgeKind.RUNS_AS, ("identities",))
_RECORDS = ("business_systems", "data_stores")

_SECTIONS: dict[str, _Section] = {
    "applications": _Section(
        AIApplication, "app", {"agents": _Link(EdgeKind.CONTAINS, ("agents",))}
    ),
    "agents": _Section(
        Agent,
        "agent",
        {
            "identity": _RUNS_AS,
            "inputs": _Link(EdgeKind.INGESTS, ("external_inputs", "data_stores")),
            "knowledge": _Link(EdgeKind.RETRIEVES_FROM, ("knowledge_sources",)),
            "models": _Link(EdgeKind.USES_MODEL, ("models",)),
            "tools": _Link(EdgeKind.CAN_INVOKE, ("tools",)),
            "users": _Link(EdgeKind.CAN_USE, ("user_groups",), reverse=True),
            # Not required: a manifest written before these fields existed stays complete.
            "delegates_to": _Link(EdgeKind.DELEGATES_TO, ("agents",)),
            "reads_memory": _Link(EdgeKind.READS_MEMORY, ("agent_memory",)),
            "writes_memory": _Link(EdgeKind.WRITES_MEMORY, ("agent_memory",)),
        },
        frozenset({"identity", "inputs", "knowledge", "models", "tools", "users"}),
    ),
    "models": _Section(ModelDeployment, "model", {}),
    "mcp_servers": _Section(McpServer, "mcp", {"provides": _Link(EdgeKind.PROVIDES, ("tools",))}),
    "agent_memory": _Section(AgentMemory, "memory", {}),
    # A tool without "identity" runs as the identity of its agent, so that field may be left out.
    "tools": _Section(
        Tool,
        "tool",
        {
            "identity": _RUNS_AS,
            "reads": _Link(EdgeKind.READS, _RECORDS),
            "writes": _Link(EdgeKind.WRITES, _RECORDS),
            "sends_to": _Link(EdgeKind.SENDS_TO, ("external_destinations",)),
        },
        frozenset({"reads", "writes", "sends_to"}),
    ),
    "knowledge_sources": _Section(
        KnowledgeSource,
        "index",
        {"content": _Link(EdgeKind.INGESTS, ("external_inputs", "data_stores"))},
        frozenset({"content"}),
    ),
    "external_inputs": _Section(ExternalInput, "input", {}),
    "user_groups": _Section(UserGroup, "users", {"roles": _ROLES}, frozenset({"roles"})),
    "identities": _Section(Identity, "identity", {"roles": _ROLES}, frozenset({"roles"})),
    "data_stores": _Section(DataStore, "store", {}),
    "business_systems": _Section(BusinessSystem, "system", {}),
    "external_destinations": _Section(ExternalDestination, "destination", {}),
}
# Relationships that an entry must state, by the prefix of its id. An entry that has no gap for one
# of them states it, which lets a manifest close the gaps of a collected snapshot.
REQUIRED_FIELDS: dict[str, frozenset[str]] = {
    spec.prefix: spec.required for spec in _SECTIONS.values() if spec.required
}
_HEADER = frozenset({"version", "name", "last_reviewed"})
_RESERVED = frozenset({"id", "kind", "provenance"})
_NOT_DESCRIBED = "not described in the manifest"


class ManifestCollector:
    def __init__(self, path: Path) -> None:
        self._path = path

    def collect(self) -> Snapshot:
        try:
            content = self._path.read_bytes()
        except OSError as error:
            raise CollectionError(f"cannot read {self._path}: {error.strerror}") from error
        try:
            return _to_snapshot(_parse(content))
        except CollectionError as error:
            raise CollectionError(f"invalid manifest {self._path}: {error}") from error


def _parse(content: bytes) -> dict[str, Any]:
    return _mapping(safe_yaml.load(content), "manifest")


def _to_snapshot(document: dict[str, Any]) -> Snapshot:
    if unknown := sorted(document.keys() - _SECTIONS.keys() - _HEADER):
        raise CollectionError(f"unknown section: {', '.join(unknown)}")
    if document.get("version") != 1:
        raise CollectionError("version: must be 1")
    reviewed = document.get("last_reviewed")
    if not isinstance(reviewed, date) or isinstance(reviewed, datetime):
        raise CollectionError("last_reviewed: must be a date such as 2026-01-31")

    entries = {
        section: {
            key: _mapping(value, f"{section}.{key}")
            for key, value in _mapping(document.get(section), section).items()
        }
        for section in _SECTIONS
    }
    nodes: list[Node] = []
    edges: list[Edge] = []
    gaps: list[CollectionGap] = []
    for section, items in entries.items():
        spec = _SECTIONS[section]
        for key, entry in items.items():
            nodes.append(_to_node(section, key, entry))
            edges.extend(_to_edges(section, key, entry, entries))
            gaps.extend(_gaps(spec, key, entry))
    try:
        return Snapshot(
            schema_version="0.8",
            collected_at=datetime.combine(reviewed, time(), UTC),
            source=document.get("name", "manifest"),
            nodes=tuple(nodes),
            edges=tuple(edges),
            gaps=tuple(sorted(gaps, key=lambda gap: gap.scope)),
        )
    except ValidationError as error:
        raise CollectionError(describe_errors(error, "manifest")) from error


def _gaps(spec: _Section, key: str, entry: dict[str, Any]) -> Iterator[CollectionGap]:
    """Report a relationship that the entry does not state."""
    for field in sorted(spec.required):
        if field not in entry:
            yield CollectionGap(scope=f"{spec.prefix}/{key}.{field}", reason=_NOT_DESCRIBED)


def _to_node(section: str, key: str, entry: dict[str, Any]) -> Node:
    spec = _SECTIONS[section]
    if reserved := sorted(_RESERVED & entry.keys()):
        raise CollectionError(f"{section}.{key}: {', '.join(reserved)} cannot be set")
    attributes = {name: value for name, value in entry.items() if name not in spec.links}
    try:
        return spec.node_type.model_validate(
            {
                "name": key,
                **attributes,
                "id": f"{spec.prefix}/{key}",
                "provenance": Provenance.DECLARED,
            }
        )
    except ValidationError as error:
        raise CollectionError(describe_errors(error, f"{section}.{key}")) from error


def _to_edges(
    section: str, key: str, entry: dict[str, Any], entries: dict[str, dict[str, Any]]
) -> Iterator[Edge]:
    spec = _SECTIONS[section]
    node_id = f"{spec.prefix}/{key}"
    for field, link in spec.links.items():
        location = f"{section}.{key}.{field}"
        for reference, value in _references(entry.get(field), link, location):
            other_id = _resolve(reference, link, entries, location)
            source, target = (other_id, node_id) if link.reverse else (node_id, other_id)
            attribute = _ATTRIBUTE.get(link.kind)
            # A delegation pair may also give a mapping of edge attributes.
            attributes = (
                _mapping(value, location)
                if isinstance(value, dict)
                else ({attribute: value} if attribute else {})
            )
            try:
                yield Edge.model_validate(
                    {
                        "source": source,
                        "target": target,
                        "kind": link.kind,
                        "provenance": Provenance.DECLARED,
                        **attributes,
                    }
                )
            except ValidationError as error:
                raise CollectionError(describe_errors(error, location)) from error


def _references(value: Any, link: _Link, location: str) -> Iterator[tuple[str, Any]]:
    if link.kind is EdgeKind.HAS_ROLE_ON:
        yield from _mapping(value, location).items()
        return
    if value is None:
        return
    if link.kind is EdgeKind.RUNS_AS:
        if not isinstance(value, str):
            raise CollectionError(f"{location}: must be the name of one identity")
        yield value, None
        return
    if not isinstance(value, list):
        raise CollectionError(f"{location}: must be a list")
    for item in cast(list[Any], value):
        if isinstance(item, dict) and link.kind in _PAIRED:
            # A pair such as {update-credit-terms: human} also states who approves the calls.
            # A delegation may give {name: {approval: human, acts_with_caller_identity: false}}.
            pair = _mapping(item, location)
            if len(pair) != 1:
                raise CollectionError(f"{location}: a pair must hold one name and one value")
            yield from pair.items()
            continue
        if not isinstance(item, str):
            raise CollectionError(f"{location}: entries must be text")
        yield item, None


def _resolve(reference: str, link: _Link, entries: dict[str, dict[str, Any]], location: str) -> str:
    """Turn a name, or a qualified name such as ``data_stores.contracts``, into a node id."""
    prefix, _, name = reference.partition(".")
    if prefix in link.sections and name in entries[prefix]:
        return f"{_SECTIONS[prefix].prefix}/{name}"
    matches = [section for section in link.sections if reference in entries[section]]
    if len(matches) != 1:
        problem = "is not defined in" if not matches else "is ambiguous between"
        sections = ", ".join(matches or link.sections)
        raise CollectionError(f"{location}: '{reference}' {problem} {sections}")
    return f"{_SECTIONS[matches[0]].prefix}/{reference}"


def _mapping(value: Any, location: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise CollectionError(f"{location}: must be a mapping")
    mapping = cast(dict[Any, Any], value)
    if not all(isinstance(key, str) for key in mapping):
        raise CollectionError(f"{location}: keys must be text")
    return cast(dict[str, Any], mapping)
