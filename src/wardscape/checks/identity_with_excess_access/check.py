from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    Identity,
    KnowledgeSource,
    ModelDeployment,
    Node,
    Tool,
    ToolEffect,
)

_TOOL_NEEDS = {EdgeKind.READS: AccessLevel.READ, EdgeKind.WRITES: AccessLevel.WRITE}
_AGENT_NEEDS = (EdgeKind.RETRIEVES_FROM, EdgeKind.USES_MODEL, EdgeKind.INGESTS)
# An agent with a gap for one of these fields, such as an AgentCore runtime whose code chooses its
# models, knowledge and tools, may use any resource of that kind. Agents use them by reading or
# calling them, which needs read (docs/specs/iam-policies.md, section 8).
_UNKNOWN_USE: dict[str, type[Node]] = {
    "models": ModelDeployment,
    "knowledge": KnowledgeSource,
    "tools": Tool,
}


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for identity in graph.nodes_of(Identity):
        roles = graph.outgoing(identity.id, EdgeKind.HAS_ROLE_ON)
        if not graph.incoming(identity.id, EdgeKind.RUNS_AS):
            continue
        # The policies of the role are not fully known, so the roles listed may be only a part.
        incomplete = f"{identity.id}.roles" in graph.gap_scopes
        if not roles and not incomplete:
            continue
        tools = _tools_of(graph, identity)
        code = [f"'{tool.name}'" for tool in tools if tool.effect is ToolEffect.CODE_EXECUTION]
        if code:
            # Arbitrary code needs whatever it uses, so its access cannot be derived from lists.
            message = (
                f"'{identity.name}' runs code written by the model through {', '.join(code)}, "
                "so the access it needs cannot be derived."
            )
            yield Outcome(Status.UNKNOWN, identity.id, message)
            continue
        needs = _needed_access(graph, identity, tools)
        may_use = _unknown_uses(graph, identity)
        excess: list[str] = []
        unknown: list[str] = []
        unstated: list[str] = []
        for role in roles:
            target = graph.nodes[role.target]
            name = target.name
            needed = needs.get(role.target)
            if needed is None and isinstance(target, may_use):
                if role.access is not None and role.access.rank > AccessLevel.READ.rank:
                    excess.append(f"'{name}' (has {role.access}, needs {AccessLevel.READ} at most)")
                else:
                    unstated.append(f"'{name}'")
            elif needed is None:
                excess.append(f"'{name}' (unused)")
            elif role.access is None:
                unknown.append(f"'{name}'")
            elif role.access.rank > needed.rank:
                excess.append(f"'{name}' (has {role.access}, needs {needed})")
        if excess:
            status = Status.FAIL
            message = f"'{identity.name}' has excess access to {', '.join(excess)}."
        elif unknown or unstated:
            status = Status.UNKNOWN
            parts: list[str] = []
            if unknown:
                parts.append(
                    f"The access of '{identity.name}' to {', '.join(unknown)} is not known."
                )
            if unstated:
                parts.append(
                    f"Whether the agents of '{identity.name}' use {', '.join(unstated)} "
                    "is not known."
                )
            message = " ".join(parts)
        elif incomplete:
            status = Status.UNKNOWN
            message = f"The policies of '{identity.name}' are not fully known."
        else:
            status = Status.PASS
            message = f"'{identity.name}' has only the access its agents use."
        yield Outcome(status, identity.id, message)


def _unknown_uses(graph: SecurityGraph, identity: Identity) -> tuple[type[Node], ...]:
    """Kinds of resource that an agent running as the identity may use beyond what is stated."""
    kinds: list[type[Node]] = []
    for edge in graph.incoming(identity.id, EdgeKind.RUNS_AS):
        node = graph.nodes[edge.source]
        if isinstance(node, Agent):
            kinds.extend(
                kind
                for field, kind in _UNKNOWN_USE.items()
                if f"{node.id}.{field}" in graph.gap_scopes
            )
    return tuple(kinds)


def _tools_of(graph: SecurityGraph, identity: Identity) -> list[Tool]:
    """The tools that act with the identity: their own, and those of its agents without one."""
    tools: list[Tool] = []
    for edge in graph.incoming(identity.id, EdgeKind.RUNS_AS):
        node = graph.nodes[edge.source]
        if isinstance(node, Tool):
            tools.append(node)
        elif isinstance(node, Agent):
            for call in graph.outgoing(node.id, EdgeKind.CAN_INVOKE):
                tool = graph.nodes[call.target]
                # A tool with its own identity does not use the identity of the agent.
                if isinstance(tool, Tool) and not graph.outgoing(tool.id, EdgeKind.RUNS_AS):
                    tools.append(tool)
    return tools


def _needed_access(
    graph: SecurityGraph, identity: Identity, tools: list[Tool]
) -> dict[str, AccessLevel]:
    """Derive the highest access level needed on each target."""
    needs: dict[str, AccessLevel] = {}
    for edge in graph.incoming(identity.id, EdgeKind.RUNS_AS):
        node = graph.nodes[edge.source]
        if isinstance(node, Agent):
            for kind in _AGENT_NEEDS:
                for use in graph.outgoing(node.id, kind):
                    needs[use.target] = AccessLevel.READ
            # Calling a tool is using it, as calling a model is. Changing its code is not.
            for call in graph.outgoing(node.id, EdgeKind.CAN_INVOKE):
                needs[call.target] = AccessLevel.READ
        elif isinstance(node, Tool):
            needs[node.id] = AccessLevel.READ
    for tool in tools:
        for kind, level in _TOOL_NEEDS.items():
            for use in graph.outgoing(tool.id, kind):
                current = needs.get(use.target)
                if current is None or level.rank > current.rank:
                    needs[use.target] = level
    return needs
