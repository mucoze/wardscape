from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import ModelDeployment, NetworkExposure

_PASSING = {
    NetworkExposure.RESTRICTED: (
        "accepts requests only from listed addresses, networks and private endpoints"
    ),
    NetworkExposure.PRIVATE: "accepts no requests from public addresses",
}


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for node in graph.nodes_of(ModelDeployment):
        if node.network_exposure is None:
            status, message = (
                Status.UNKNOWN,
                f"It is not known from which networks '{node.name}' accepts requests.",
            )
        elif node.network_exposure is NetworkExposure.PUBLIC:
            status, message = Status.FAIL, f"'{node.name}' accepts requests from any address."
        else:
            status, message = Status.PASS, f"'{node.name}' {_PASSING[node.network_exposure]}."
        yield Outcome(
            status,
            node.id,
            message,
            fixes=(
                Fix(
                    node_id=node.id,
                    attribute="network_exposure",
                    value=NetworkExposure.PRIVATE.value,
                ),
            ),
        )
