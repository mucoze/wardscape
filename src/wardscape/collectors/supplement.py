"""Combine a collected snapshot with a manifest that states what the collector could not see.

A manifest entry describes the collected resource with the same id. Facts that one source states are
kept; facts that the sources state differently become unknown, with a gap. A gap closes when the
other source states the field, whether an attribute or a relationship. This relies on a contract
for collectors: they report a gap for every relationship that they cover but cannot state.
"""

from pydantic import BaseModel, ValidationError

from wardscape.collectors.aws_logging import TOOL_CALL_LOGGING
from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.collectors.manifest import REQUIRED_FIELDS
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import Agent, Node, Provenance, Tool
from wardscape.model.snapshot import CollectionGap, Snapshot

DISAGREE = "the collected configuration and the manifest disagree"

_NODE_IDENTITY = frozenset({"id", "kind", "name", "provenance"})
_EDGE_IDENTITY = frozenset({"source", "target", "kind", "provenance"})
_STRENGTH = [Provenance.INFERRED, Provenance.DECLARED, Provenance.OBSERVED]


def supplement(collected: Snapshot, manifest: Snapshot) -> Snapshot:
    collected_nodes = {node.id: node for node in collected.nodes}
    manifest_nodes = {node.id: node for node in manifest.nodes}
    gaps: dict[str, CollectionGap] = {}

    nodes = dict(collected_nodes)
    for node_id, node in manifest_nodes.items():
        known = nodes.get(node_id)
        if known is None:
            _reject_missing_region(collected, node_id)
            nodes[node_id] = node
            continue
        if known.kind != node.kind:
            raise CollectionError(
                f"{node_id}: is a {known.kind} in the collected configuration "
                f"and a {node.kind} in the manifest"
            )
        nodes[node_id], conflicts = _combine(known, node, _NODE_IDENTITY, node_id)
        for field in conflicts:
            _add(gaps, CollectionGap(scope=f"{node_id}.{field}", reason=DISAGREE))

    edges: dict[tuple[str, str, EdgeKind], Edge] = {
        (edge.source, edge.target, edge.kind): edge for edge in collected.edges
    }
    for edge in manifest.edges:
        key = (edge.source, edge.target, edge.kind)
        label = f"{edge.source} -{edge.kind}-> {edge.target}"
        if key not in edges:
            edges[key] = edge
            continue
        edges[key], conflicts = _combine(edges[key], edge, _EDGE_IDENTITY, label)
        for field in conflicts:
            _add(gaps, CollectionGap(scope=f"{label}.{field}", reason=DISAGREE))

    manifest_gaps = {gap.scope for gap in manifest.gaps}
    collected_gaps = {gap.scope for gap in collected.gaps}
    runs_as = {edge.source for edge in manifest.edges if edge.kind is EdgeKind.RUNS_AS}
    invoked = {edge.target for edge in manifest.edges if edge.kind is EdgeKind.CAN_INVOKE}
    linked = {(edge.source, edge.kind.value) for edge in manifest.edges}
    tool_call_gaps: list[CollectionGap] = []
    for gap in collected.gaps:
        node_id, _, field = gap.scope.rpartition(".")
        if field == TOOL_CALL_LOGGING:
            tool_call_gaps.append(gap)
            continue
        # A tool whose callers a collector cannot see, such as a gateway target, is stated by the
        # agent in the manifest that invokes it.
        if field == "callers" and node_id in invoked:
            continue
        described = manifest_nodes.get(node_id)
        if described is not None and _states(described, field, manifest_gaps, runs_as, linked):
            continue
        _add(gaps, gap)
    for gap in manifest.gaps:
        node_id, _, _ = gap.scope.rpartition(".")
        # The collector reports every field that it cannot state, so it stated this one.
        if node_id in collected_nodes and gap.scope not in collected_gaps:
            continue
        _add(gaps, gap)

    for gap in tool_call_gaps:
        _settle_tool_calls(gap, nodes, edges, gaps, manifest_nodes)

    try:
        return Snapshot(
            schema_version="0.8",
            collected_at=collected.collected_at,
            source=f"{collected.source} + manifest:{manifest.source}",
            nodes=tuple(nodes[node_id] for node_id in sorted(nodes)),
            edges=tuple(edges[key] for key in sorted(edges)),
            gaps=tuple(gaps[scope] for scope in sorted(gaps)),
        )
    except ValidationError as error:
        raise CollectionError(describe_errors(error, "snapshot")) from error


def _reject_missing_region(collected: Snapshot, node_id: str) -> None:
    """Fail when a manifest id lacks the region that an account snapshot puts in its ids.

    Without this, the entry would match nothing and be kept as a second, declared resource.
    """
    if not collected.source.startswith("bedrock:"):
        return
    prefix, _, key = node_id.partition("/")
    scope, _, account_list = collected.source.removeprefix("bedrock:").partition("@")
    # Without accounts the list is empty and the one prefix is the region alone.
    accounts = [f"{account}/" for account in account_list.split(",")] if account_list else [""]
    ids = {node.id for node in collected.nodes}
    keys = [
        f"{account}{region}/{key}"
        for account in accounts
        for region in scope.split(",")
        if f"{prefix}/{account}{region}/{key}" in ids
    ]
    if keys:
        raise CollectionError(
            f"{node_id}: the collected ids carry a region; write {' or '.join(keys)} as the key"
        )


def _states(
    described: Node,
    field: str,
    manifest_gaps: set[str],
    runs_as: set[str],
    linked: set[tuple[str, str]],
) -> bool:
    """Whether the manifest entry for a resource states one of its attributes or relationships."""
    node_id = described.id
    if field in type(described).model_fields and field not in _NODE_IDENTITY:
        return getattr(described, field) is not None
    prefix = node_id.split("/", 1)[0]
    if field in REQUIRED_FIELDS.get(prefix, frozenset()):
        return f"{node_id}.{field}" not in manifest_gaps
    # A tool may leave its identity out, so only a named identity states it.
    # Delegation, memory and the tools of a server are optional in a manifest, so only a
    # relationship that it lists states them.
    return (field == "identity" and node_id in runs_as) or (node_id, field) in linked


def _combine[Item: BaseModel](
    collected: Item, manifest: Item, identity: frozenset[str], label: str
) -> tuple[Item, list[str]]:
    """Keep what one source states. A value that the sources state differently becomes unknown."""
    values = collected.model_dump()
    other = manifest.model_dump()
    conflicts: list[str] = []
    for field in type(collected).model_fields:
        if field in identity:
            continue
        if values[field] is None:
            values[field] = other[field]
        elif other[field] is not None and values[field] != other[field]:
            values[field] = None
            conflicts.append(field)
    values["provenance"] = max(values["provenance"], other["provenance"], key=_STRENGTH.index)
    try:
        return type(collected).model_validate(values), conflicts
    except ValidationError as error:
        raise CollectionError(describe_errors(error, label)) from error


def _add(gaps: dict[str, CollectionGap], gap: CollectionGap) -> None:
    gaps.setdefault(gap.scope, gap)


def _settle_tool_calls(
    gap: CollectionGap,
    nodes: dict[str, Node],
    edges: dict[tuple[str, str, EdgeKind], Edge],
    gaps: dict[str, CollectionGap],
    manifest_nodes: dict[str, Node],
) -> None:
    """Decide audit_logging of an agent whose tool calls only its tools log.

    The manifest states the tools. All of them logging their calls makes the agent logged; one
    that does not makes it not logged. A manifest that states audit_logging itself wins unless
    the tools contradict it.
    """
    node_id = gap.scope.rpartition(".")[0]
    agent = nodes.get(node_id)
    if not isinstance(agent, Agent):
        _add(gaps, gap)
        return
    derived = _tool_call_logging(node_id, nodes, edges, gaps)
    stated = manifest_nodes.get(node_id)
    stated_value = stated.audit_logging if isinstance(stated, Agent) else None
    if stated_value is not None:
        if derived is not None and derived != stated_value:
            nodes[node_id] = agent.model_copy(update={"audit_logging": None})
            _add(gaps, CollectionGap(scope=f"{node_id}.audit_logging", reason=DISAGREE))
        return
    if derived is None:
        _add(gaps, gap)
        return
    nodes[node_id] = agent.model_copy(update={"audit_logging": derived})


def _tool_call_logging(
    node_id: str,
    nodes: dict[str, Node],
    edges: dict[tuple[str, str, EdgeKind], Edge],
    gaps: dict[str, CollectionGap],
) -> bool | None:
    """False if a tool of the agent does not log its calls, True if every tool does."""
    if f"{node_id}.tools" in gaps:
        return None
    tools = [
        nodes[target]
        for (source, target, kind) in edges
        if source == node_id and kind is EdgeKind.CAN_INVOKE
    ]
    values = [tool.call_logging if isinstance(tool, Tool) else None for tool in tools]
    if False in values:
        return False
    return True if all(value is True for value in values) else None
