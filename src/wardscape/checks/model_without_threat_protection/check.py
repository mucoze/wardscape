from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import ModelDeployment


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in graph.nodes_of(ModelDeployment):
        if node.threat_protection is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known whether a threat detection service watches requests to "
                f"'{node.name}'.",
            )
        elif node.threat_protection:
            status, message = (
                Status.PASS,
                f"A threat detection service watches requests to '{node.name}'.",
            )
        else:
            status, message = (
                Status.FAIL,
                f"No threat detection service watches requests to '{node.name}'.",
            )
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(Fix(node_id=node.id, attribute="threat_protection", value=True),),
        )
