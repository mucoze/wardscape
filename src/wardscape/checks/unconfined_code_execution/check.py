from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import FileAccess, NetworkAccess, Tool, ToolEffect

_FILES = {
    FileAccess.NONE: "the code cannot change files",
    FileAccess.LIMITED: "the code can change only files inside defined roots",
    FileAccess.FULL: "the code can change any file its identity can",
}
_NETWORK = {
    NetworkAccess.BLOCKED: "the code cannot reach the network",
    NetworkAccess.RESTRICTED: "the code can reach only allowed hosts",
    NetworkAccess.OPEN: "the code can reach any host",
}


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    """Report code run by the model that is not confined by a boundary."""
    called = {edge.target for edge in graph.edges_of(EdgeKind.CAN_INVOKE)}
    for tool in graph.nodes_of(Tool):
        if tool.id not in called or tool.effect is not ToolEffect.CODE_EXECUTION:
            continue
        holds = [
            _clause(tool.file_access, _FILES, "it is not known which files the code can change"),
            _clause(
                tool.network_access,
                _NETWORK,
                "it is not known whether the code can reach the network",
            ),
        ]
        if tool.file_access is FileAccess.FULL or tool.network_access is NetworkAccess.OPEN:
            status = Status.FAIL
        elif tool.file_access is None or tool.network_access is None:
            status = Status.UNKNOWN
        else:
            status = Status.PASS
        yield Outcome(
            status, tool.id, f"'{tool.name}' runs code written by the model: {'; '.join(holds)}."
        )


def _clause[T](value: T | None, known: dict[T, str], missing: str) -> str:
    return known[value] if value is not None else missing
