"""Build the influence graph used for path analysis."""

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

import networkx as nx

from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import Approval, Node
from wardscape.model.snapshot import TOOL_EFFECTS_FIELD, Snapshot

# Content flows from the target of these relationships back to the source. An agent that
# retrieves from an index, for example, is influenced by that index.
_REVERSED = frozenset({EdgeKind.INGESTS, EdgeKind.RETRIEVES_FROM})
_FORWARD = frozenset({EdgeKind.CAN_INVOKE, EdgeKind.WRITES, EdgeKind.SENDS_TO})


@dataclass(frozen=True)
class SecurityGraph:
    """Indexed snapshot plus a directed graph of who can influence what."""

    nodes: dict[str, Node]
    edges: tuple[Edge, ...]
    influence: "nx.DiGraph[Any]"
    _outgoing: dict[tuple[str, EdgeKind], list[Edge]]
    _incoming: dict[tuple[str, EdgeKind], list[Edge]]
    # Scopes of the gaps of the snapshot, so that a rule can tell that a fact is missing.
    gap_scopes: frozenset[str] = frozenset()

    def nodes_of[T](self, node_type: type[T]) -> Iterable[T]:
        return (node for node in self.nodes.values() if isinstance(node, node_type))

    def edges_of(self, kind: EdgeKind) -> Iterable[Edge]:
        return (edge for edge in self.edges if edge.kind is kind)

    def outgoing(self, node_id: str, kind: EdgeKind) -> Sequence[Edge]:
        return self._outgoing.get((node_id, kind), ())

    def incoming(self, node_id: str, kind: EdgeKind) -> Sequence[Edge]:
        return self._incoming.get((node_id, kind), ())


def build_graph(snapshot: Snapshot) -> SecurityGraph:
    # Sorting makes tie-breaking between equally short paths independent of input order.
    nodes = {node.id: node for node in sorted(snapshot.nodes, key=lambda node: node.id)}
    edges = tuple(
        sorted(snapshot.edges, key=lambda edge: (edge.source, edge.target, edge.kind.value))
    )
    influence: nx.DiGraph[Any] = nx.DiGraph()
    influence.add_nodes_from(nodes)
    outgoing: defaultdict[tuple[str, EdgeKind], list[Edge]] = defaultdict(list)
    incoming: defaultdict[tuple[str, EdgeKind], list[Edge]] = defaultdict(list)
    for edge in edges:
        outgoing[edge.source, edge.kind].append(edge)
        incoming[edge.target, edge.kind].append(edge)
        if edge.kind in _REVERSED:
            influence.add_edge(edge.target, edge.source, provenance=edge.provenance)
        elif edge.kind in _FORWARD:
            influence.add_edge(edge.source, edge.target, provenance=edge.provenance)
        elif edge.kind is EdgeKind.DELEGATES_TO and edge.approval is not Approval.HUMAN:
            # A person who decides each delegation stops what the first agent read from steering
            # the second. A cycle between agents is harmless: shortest paths repeat no node.
            influence.add_edge(edge.source, edge.target, provenance=edge.provenance)
    gap_scopes = {gap.scope for gap in snapshot.gaps}
    for edge in edges:
        if edge.kind is EdgeKind.PROVIDES and f"{edge.source}.{TOOL_EFFECTS_FIELD}" in gap_scopes:
            gap_scopes.update(f"{edge.target}.{field}" for field in ("reads", "writes", "sends_to"))
    return SecurityGraph(
        nodes=nodes,
        edges=edges,
        influence=influence,
        _outgoing=dict(outgoing),
        _incoming=dict(incoming),
        gap_scopes=frozenset(gap_scopes),
    )
