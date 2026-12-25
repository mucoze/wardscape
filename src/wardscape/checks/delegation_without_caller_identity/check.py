from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import step
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Approval


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for edge in graph.edges_of(EdgeKind.DELEGATES_TO):
        source, target = graph.nodes[edge.source], graph.nodes[edge.target]
        route = f"'{source.name}' delegates to '{target.name}'"
        steps = (step(source), step(target, edge.provenance))
        if edge.approval is Approval.HUMAN:
            status, message = Status.PASS, f"{route}, and a person approves each delegation."
        elif edge.acts_with_caller_identity is True:
            status = Status.PASS
            message = f"{route}, which works with the permissions of the user."
        elif edge.acts_with_caller_identity is None:
            status = Status.UNKNOWN
            message = f"{route}. It is not known whose permissions the second agent uses."
        else:
            status = Status.FAIL
            message = f"{route}, which works with its own identity, not the user's permissions."
        yield Outcome(
            status,
            target.id,
            message,
            steps,
            fixes=(
                Fix(
                    node_id=target.id,
                    source=source.id,
                    attribute="acts_with_caller_identity",
                    value=True,
                ),
            ),
        )
