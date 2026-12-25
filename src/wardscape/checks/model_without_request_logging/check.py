from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import ModelDeployment


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in graph.nodes_of(ModelDeployment):
        if node.request_logging is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known whether requests to '{node.name}' are logged.",
            )
        elif node.request_logging:
            status, message = Status.PASS, f"Requests to '{node.name}' are logged."
        else:
            status, message = Status.FAIL, f"Requests to '{node.name}' are not logged."
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(Fix(node_id=node.id, attribute="request_logging", value=True),),
        )
