from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import find_user_paths
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Sensitivity


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for path in find_user_paths(graph):
        users, agent, via, store = path.users, path.agent, path.via, path.store
        if store.sensitivity is Sensitivity.PUBLIC:
            continue
        route = (
            f"'{users.name}' has no recorded role on '{store.name}' but can reach it "
            f"through '{agent.name}' and '{via.name}'"
        )
        if via.per_user_authorization is True:
            status, message = Status.PASS, f"{route}, which checks the user's permissions."
        elif store.sensitivity is None:
            status = Status.UNKNOWN
            message = f"{route}. The sensitivity of the data is not known."
        elif via.per_user_authorization is None:
            status = Status.UNKNOWN
            message = f"{route}. It is not known whether the user's permissions are checked."
        else:
            status = Status.FAIL
            message = f"{route}. The user's permissions are not checked."
        yield Outcome(
            status,
            store.id,
            message,
            path.steps,
            fixes=(Fix(node_id=via.id, attribute="per_user_authorization", value=True),),
        )
