from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import AgentMemory, MemoryScope, Sensitivity, TenantIsolation


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for memory in graph.nodes_of(AgentMemory):
        if not graph.incoming(memory.id, EdgeKind.READS_MEMORY):
            continue
        if memory.scope is MemoryScope.SESSION or memory.sensitivity is Sensitivity.PUBLIC:
            continue
        match memory.tenant_isolation:
            case TenantIsolation.SINGLE_TENANT:
                continue
            case TenantIsolation.ENFORCED:
                status = Status.PASS
                message = f"Reads of '{memory.name}' are limited to the caller's tenant."
            case TenantIsolation.NOT_ENFORCED:
                status = Status.FAIL
                message = f"Reads of '{memory.name}' are not limited to the caller's tenant."
            case None:
                status = Status.UNKNOWN
                message = f"It is not known whether '{memory.name}' isolates tenants."
        yield Outcome(
            status,
            memory.id,
            message,
            fixes=(
                Fix(
                    node_id=memory.id,
                    attribute="tenant_isolation",
                    value=TenantIsolation.ENFORCED.value,
                ),
            ),
        )
