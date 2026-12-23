from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import Agent, Identity


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for identity in graph.nodes_of(Identity):
        agents = [
            node
            for edge in graph.incoming(identity.id, EdgeKind.RUNS_AS)
            if isinstance(node := graph.nodes[edge.source], Agent)
        ]
        if len(agents) > 1:
            names = ", ".join(f"'{agent.name}'" for agent in agents)
            yield Outcome(Status.FAIL, identity.id, f"'{identity.name}' is shared by {names}.")
        elif agents:
            message = f"Only '{agents[0].name}' runs as '{identity.name}'."
            yield Outcome(Status.PASS, identity.id, message)
