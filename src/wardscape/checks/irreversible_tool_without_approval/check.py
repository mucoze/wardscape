from collections.abc import Iterator

from wardscape.checks.base import Outcome, explain_approval
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import step
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Agent, Approval, Tool, ToolEffect


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    """Report each agent that can call an irreversible tool, or run code through one."""
    for edge in graph.edges_of(EdgeKind.CAN_INVOKE):
        agent, tool = graph.nodes[edge.source], graph.nodes[edge.target]
        if not isinstance(agent, Agent) or not isinstance(tool, Tool):
            continue
        if tool.effect in (ToolEffect.READ, ToolEffect.WRITE):
            continue
        approval, clause = explain_approval(edge.approval)
        if approval is Status.PASS:
            status = Status.PASS
            message = f"A person approves each call of '{tool.name}' by '{agent.name}'."
        elif tool.effect is None:
            status, message = Status.UNKNOWN, f"The effect of '{tool.name}' is not known."
        elif approval is Status.UNKNOWN:
            status = Status.UNKNOWN
            message = f"It is not known who approves calls of '{tool.name}' by '{agent.name}'."
        else:
            action = "run code through" if tool.effect is ToolEffect.CODE_EXECUTION else "call"
            status = Status.FAIL
            message = f"'{agent.name}' can {action} '{tool.name}' and {clause}."
        yield Outcome(
            status,
            tool.id,
            message,
            (step(agent), step(tool, edge.provenance)),
            fixes=(
                Fix(
                    node_id=tool.id,
                    source=agent.id,
                    attribute="approval",
                    value=Approval.HUMAN.value,
                ),
            ),
        )
