from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import ModelDeployment


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in graph.nodes_of(ModelDeployment):
        if not graph.incoming(node.id, EdgeKind.USES_MODEL):
            continue
        if node.prompt_attack_filter is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known whether '{node.name}' filters prompt attacks.",
            )
        elif node.prompt_attack_filter:
            status, message = Status.PASS, f"'{node.name}' filters prompt attacks."
        else:
            status, message = Status.FAIL, f"'{node.name}' does not filter prompt attacks."
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(Fix(node_id=node.id, attribute="prompt_attack_filter", value=True),),
        )
