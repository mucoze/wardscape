from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import KnowledgeSource, ModelDeployment


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in (*graph.nodes_of(ModelDeployment), *graph.nodes_of(KnowledgeSource)):
        if node.key_access_enabled is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known whether '{node.name}' accepts shared keys.",
            )
        elif node.key_access_enabled:
            status, message = Status.FAIL, f"'{node.name}' accepts a shared key."
        else:
            status, message = Status.PASS, f"'{node.name}' does not accept shared keys."
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(Fix(node_id=node.id, attribute="key_access_enabled", value=False),),
        )
