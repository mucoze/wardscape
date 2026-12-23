from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Agent


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in graph.nodes_of(Agent):
        if node.audit_logging is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known whether tool calls by '{node.name}' are logged.",
            )
        elif node.audit_logging:
            status, message = Status.PASS, f"Tool calls by '{node.name}' are logged."
        else:
            status, message = Status.FAIL, f"Tool calls by '{node.name}' are not logged."
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(Fix(node_id=node.id, attribute="audit_logging", value=True),),
        )
