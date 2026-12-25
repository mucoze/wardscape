"""Find the routes that external input, outside tools and users can take through agents."""

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise
from typing import cast

import networkx as nx

from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.finding import PathStep
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    Approval,
    BusinessSystem,
    DataStore,
    ExternalDestination,
    ExternalInput,
    KnowledgeSource,
    MemoryScope,
    Node,
    Provenance,
    Tool,
    ToolOrigin,
    Trust,
    UserGroup,
)

# Tools whose description and results another party controls. A tool of unknown origin is a
# source of unknown trust; tools of the application or the platform are not sources.
_UNTRUSTED_ORIGINS = frozenset({ToolOrigin.THIRD_PARTY, ToolOrigin.USERS})


@dataclass(frozen=True)
class ToolPath[T]:
    """A route from a source of content through an agent to a tool that acts on a target."""

    source: ExternalInput | Tool
    agent: Agent
    tool: Tool
    target: T
    approval: Approval | None
    steps: tuple[PathStep, ...]

    @property
    def source_trust(self) -> Trust | None:
        if isinstance(self.source, ExternalInput):
            return self.source.trust
        return Trust.UNTRUSTED if self.source.origin in _UNTRUSTED_ORIGINS else None


def find_write_paths(graph: SecurityGraph) -> Iterator[ToolPath[BusinessSystem]]:
    return _find_tool_paths(graph, EdgeKind.WRITES, BusinessSystem)


def find_send_paths(graph: SecurityGraph) -> Iterator[ToolPath[ExternalDestination]]:
    return _find_tool_paths(graph, EdgeKind.SENDS_TO, ExternalDestination)


@dataclass(frozen=True)
class UserPath:
    """A user group reading a data store with the access of an agent."""

    users: UserGroup
    agent: Agent
    via: Tool | KnowledgeSource
    store: DataStore
    steps: tuple[PathStep, ...]


def find_user_paths(graph: SecurityGraph) -> Iterator[UserPath]:
    """Yield routes to data stores on which the user group has no role of its own."""
    for edge in graph.edges_of(EdgeKind.CAN_USE):
        users, agent = graph.nodes[edge.source], graph.nodes[edge.target]
        if not isinstance(users, UserGroup) or not isinstance(agent, Agent):
            continue
        own_access = {role.target for role in graph.outgoing(users.id, EdgeKind.HAS_ROLE_ON)}
        for via, store, links in _agent_reads(graph, agent):
            if store.id not in own_access:
                steps = (
                    step(users),
                    step(agent, edge.provenance),
                    step(via, links[0].provenance),
                    step(store, links[1].provenance),
                )
                yield UserPath(users, agent, via, store, steps)


def find_readable_stores(graph: SecurityGraph, agent: Agent) -> tuple[DataStore, ...]:
    """Return the data stores an agent can read through tools or retrieval."""
    stores = {store.id: store for _, store, _ in _agent_reads(graph, agent)}
    for edge in graph.outgoing(agent.id, EdgeKind.INGESTS):
        node = graph.nodes[edge.target]
        if isinstance(node, DataStore):
            stores[node.id] = node
    return tuple(stores[store_id] for store_id in sorted(stores))


def _agent_reads(
    graph: SecurityGraph, agent: Agent
) -> Iterator[tuple[Tool | KnowledgeSource, DataStore, tuple[Edge, Edge]]]:
    for first, second in (
        (EdgeKind.CAN_INVOKE, EdgeKind.READS),
        (EdgeKind.RETRIEVES_FROM, EdgeKind.INGESTS),
    ):
        for access in graph.outgoing(agent.id, first):
            via = graph.nodes[access.target]
            for content in graph.outgoing(via.id, second):
                store = graph.nodes[content.target]
                if isinstance(via, Tool | KnowledgeSource) and isinstance(store, DataStore):
                    yield via, store, (access, content)


def _find_tool_paths[T](
    graph: SecurityGraph, kind: EdgeKind, target_type: type[T]
) -> Iterator[ToolPath[T]]:
    """Yield one shortest path per source, agent, tool and target.

    Keeping the agent in the key means two agents sharing a tool are both reported.
    """
    routes: list[tuple[Agent, Tool, str, T, Approval | None]] = []
    for edge in graph.edges_of(kind):
        tool, target = graph.nodes[edge.source], graph.nodes[edge.target]
        if isinstance(tool, Tool) and isinstance(target, target_type):
            for invocation in graph.incoming(tool.id, EdgeKind.CAN_INVOKE):
                agent = graph.nodes[invocation.source]
                if isinstance(agent, Agent):
                    routes.append((agent, tool, edge.target, target, invocation.approval))

    for source in graph.nodes_of(ExternalInput):
        reachable = _shortest_paths(graph, source.id)
        for agent, tool, target_id, target, approval in routes:
            if agent.id in reachable:
                node_ids = [*reachable[agent.id], tool.id, target_id]
                yield ToolPath(source, agent, tool, target, approval, _to_steps(graph, node_ids))

    for source in graph.nodes_of(Tool):
        if source.origin in (ToolOrigin.APPLICATION, ToolOrigin.PLATFORM):
            continue
        reachable_from_tool = _reachable_from_tool(graph, source)
        for agent, tool, target_id, target, approval in routes:
            # A tool that writes or sends itself is the action, not a source that drives it.
            if tool.id != source.id and agent.id in reachable_from_tool:
                node_ids, link = reachable_from_tool[agent.id]
                steps = (step(source), *_to_steps(graph, [*node_ids, tool.id, target_id], link))
                yield ToolPath(source, agent, tool, target, approval, steps)


@dataclass(frozen=True)
class MemoryPath:
    """A route from a source of content through a writing agent into memory that agents read."""

    source: ExternalInput | Tool
    writer: Agent
    memory: AgentMemory
    readers: tuple[Agent, ...]
    steps: tuple[PathStep, ...]

    @property
    def source_trust(self) -> Trust | None:
        if isinstance(self.source, ExternalInput):
            return self.source.trust
        return Trust.UNTRUSTED if self.source.origin in _UNTRUSTED_ORIGINS else None


def find_memory_paths(graph: SecurityGraph) -> Iterator[MemoryPath]:
    """Yield one shortest path per source, writing agent and memory that some agent reads.

    Memory of a single session is left out: nothing a run writes there reaches another run.
    """
    for memory in graph.nodes_of(AgentMemory):
        if memory.scope is MemoryScope.SESSION:
            continue
        readers = tuple(
            reader
            for edge in graph.incoming(memory.id, EdgeKind.READS_MEMORY)
            if isinstance(reader := graph.nodes[edge.source], Agent)
        )
        if not readers:
            continue
        for write in graph.incoming(memory.id, EdgeKind.WRITES_MEMORY):
            writer = graph.nodes[write.source]
            if not isinstance(writer, Agent):
                continue
            last = step(memory, write.provenance)
            for source in graph.nodes_of(ExternalInput):
                reachable = _shortest_paths(graph, source.id)
                if writer.id in reachable:
                    steps = (*_to_steps(graph, reachable[writer.id]), last)
                    yield MemoryPath(source, writer, memory, readers, steps)
            for tool in graph.nodes_of(Tool):
                if tool.origin in (ToolOrigin.APPLICATION, ToolOrigin.PLATFORM):
                    continue
                from_tool = _reachable_from_tool(graph, tool)
                if writer.id in from_tool:
                    node_ids, link = from_tool[writer.id]
                    steps = (step(tool), *_to_steps(graph, node_ids, link), last)
                    yield MemoryPath(tool, writer, memory, readers, steps)


def _reachable_from_tool(
    graph: SecurityGraph, source: Tool
) -> dict[str, tuple[list[str], Provenance]]:
    """Return the shortest path from an agent that calls the tool to each node it influences.

    Influence starts at each calling agent and never passes through the tool to the others, so
    each path also carries how the call of the tool was established.
    """
    best: dict[str, tuple[list[str], Provenance]] = {}
    for invocation in graph.incoming(source.id, EdgeKind.CAN_INVOKE):
        if not isinstance(graph.nodes[invocation.source], Agent):
            continue
        for node_id, node_ids in _shortest_paths(graph, invocation.source).items():
            if node_id not in best or len(node_ids) < len(best[node_id][0]):
                best[node_id] = (node_ids, invocation.provenance)
    return best


def _shortest_paths(graph: SecurityGraph, source_id: str) -> dict[str, list[str]]:
    return cast(dict[str, list[str]], nx.single_source_shortest_path(graph.influence, source_id))


def _to_steps(
    graph: SecurityGraph, node_ids: list[str], first_link: Provenance | None = None
) -> tuple[PathStep, ...]:
    links = [graph.influence.edges[pair]["provenance"] for pair in pairwise(node_ids)]
    return tuple(
        step(graph.nodes[node_id], link)
        for node_id, link in zip(node_ids, [first_link, *links], strict=True)
    )


def step(node: Node, link: Provenance | None = None) -> PathStep:
    """Describe a resource as one step of a path."""
    return PathStep(
        node_id=node.id,
        node_name=node.name,
        node_kind=node.kind,
        node_provenance=node.provenance,
        link_provenance=link,
    )


# Gap fields that leave an agent's own inputs or tool list unknown, and the fields of a tool that
# leave what it writes or sends unknown.
_AGENT_PATH_GAPS = ("inputs", "tools", "delegates_to")
_TOOL_PATH_GAPS = ("writes", "sends_to")


def agents_without_path_verdict(graph: SecurityGraph) -> tuple[str, ...]:
    """Return the ids of agents that the two path rules cannot judge because of collection gaps.

    The path code yields an outcome only for a complete route, so a gap in an input, in a tool
    list or in what a tool writes or sends leaves no result at all, not even ``unknown``.
    """
    unjudged: set[str] = set()
    for agent in graph.nodes_of(Agent):
        if any(f"{agent.id}.{field}" in graph.gap_scopes for field in _AGENT_PATH_GAPS):
            unjudged.add(agent.id)
    for edge in graph.edges_of(EdgeKind.CAN_INVOKE):
        if any(f"{edge.target}.{field}" in graph.gap_scopes for field in _TOOL_PATH_GAPS):
            unjudged.add(edge.source)
    return tuple(sorted(item for item in unjudged if isinstance(graph.nodes[item], Agent)))


# Gap fields that leave the memory an agent reads or writes unknown.
_AGENT_MEMORY_GAPS = ("reads_memory", "writes_memory")


def agents_without_memory_verdict(graph: SecurityGraph) -> tuple[str, ...]:
    """Return the ids of agents whose memory the two memory rules cannot judge because of gaps.

    Both rules start from memory the snapshot shows, so memory hidden by a gap gives no result at
    all, not even ``unknown``.
    """
    return tuple(
        sorted(
            agent.id
            for agent in graph.nodes_of(Agent)
            if any(f"{agent.id}.{field}" in graph.gap_scopes for field in _AGENT_MEMORY_GAPS)
        )
    )
