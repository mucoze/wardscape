from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import KnowledgeSource, TenantIsolation


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    retrieved = {edge.target for edge in graph.edges_of(EdgeKind.RETRIEVES_FROM)}
    for source in graph.nodes_of(KnowledgeSource):
        if source.id not in retrieved:
            continue
        match source.tenant_isolation:
            case TenantIsolation.SINGLE_TENANT:
                continue
            case TenantIsolation.ENFORCED:
                status = Status.PASS
                message = f"Retrieval from '{source.name}' is limited to the caller's tenant."
            case TenantIsolation.NOT_ENFORCED:
                status = Status.FAIL
                message = f"Retrieval from '{source.name}' is not limited to the caller's tenant."
            case None:
                status = Status.UNKNOWN
                message = f"It is not known whether '{source.name}' isolates tenants."
        yield Outcome(
            status,
            source.id,
            message,
            fixes=(
                Fix(
                    node_id=source.id,
                    attribute="tenant_isolation",
                    value=TenantIsolation.ENFORCED.value,
                ),
            ),
        )
