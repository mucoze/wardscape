from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import McpServer, ToolOrigin

_OUTSIDE = {
    ToolOrigin.THIRD_PARTY: "a third party",
    ToolOrigin.USERS: "users",
    None: "a party that is not known",
}


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for server in graph.nodes_of(McpServer):
        if server.origin in (ToolOrigin.APPLICATION, ToolOrigin.PLATFORM):
            continue
        tools = graph.outgoing(server.id, EdgeKind.PROVIDES)
        if not tools:
            continue
        controller = _OUTSIDE[server.origin]
        subject = f"'{server.name}', which {controller} controls"
        if server.version_pinned is True:
            status, message = Status.PASS, f"{subject}, is pinned to a version."
        elif server.version_pinned is None:
            status = Status.UNKNOWN
            message = (
                f"It is not known whether '{server.name}', which {controller} controls, is pinned."
            )
        else:
            status = Status.FAIL
            message = (
                f"{subject}, can change its tools without notice because no version is pinned."
            )
        yield Outcome(
            status,
            server.id,
            message,
            fixes=(Fix(node_id=server.id, attribute="version_pinned", value=True),),
        )
