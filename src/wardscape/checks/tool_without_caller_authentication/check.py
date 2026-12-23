from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import BusinessSystem, ExternalDestination, Tool


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    """Report tools with an endpoint of their own that may act on a target for any caller.

    A tool for which nobody stated the question, with no value and no gap, runs inside an agent
    and has no caller of its own, so it gives no outcome.
    """
    for tool in graph.nodes_of(Tool):
        asked = tool.caller_authentication is not None or (
            f"{tool.id}.caller_authentication" in graph.gap_scopes
        )
        if not asked:
            continue
        acts_on = _targets(graph, tool)
        effect_unknown = any(f"{tool.id}.{field}" in graph.gap_scopes for field in _EFFECTS)
        fixes = (Fix(node_id=tool.id, attribute="caller_authentication", value=True),)
        if acts_on and tool.caller_authentication is True:
            yield Outcome(
                Status.PASS,
                tool.id,
                f"'{tool.name}', which {' and '.join(acts_on)}, requires its callers to "
                "authenticate.",
            )
        elif tool.caller_authentication is True:
            continue
        elif acts_on and tool.caller_authentication is False:
            yield Outcome(
                Status.FAIL,
                tool.id,
                f"'{tool.name}', which {' and '.join(acts_on)}, takes calls from anyone who "
                "can reach it.",
                fixes=fixes,
            )
        elif acts_on:
            yield Outcome(
                Status.UNKNOWN,
                tool.id,
                f"It is not known whether '{tool.name}', which {' and '.join(acts_on)}, "
                "requires its callers to be authorized.",
            )
        elif effect_unknown:
            what = (
                "anyone can call"
                if tool.caller_authentication is False
                else "it is not known who may call"
            )
            yield Outcome(
                Status.UNKNOWN,
                tool.id,
                f"{what.capitalize()} '{tool.name}'; whether it writes to a business system or "
                "sends to an outside recipient is not known.",
            )


_EFFECTS = ("writes", "sends_to")


def _targets(graph: SecurityGraph, tool: Tool) -> list[str]:
    result: list[str] = []
    for kind, node_type, verb in (
        (EdgeKind.WRITES, BusinessSystem, "writes to"),
        (EdgeKind.SENDS_TO, ExternalDestination, "sends to"),
    ):
        names = sorted(
            graph.nodes[edge.target].name
            for edge in graph.outgoing(tool.id, kind)
            if isinstance(graph.nodes[edge.target], node_type)
        )
        if names:
            result.append(f"{verb} {', '.join(repr(name) for name in names)}")
    return result
