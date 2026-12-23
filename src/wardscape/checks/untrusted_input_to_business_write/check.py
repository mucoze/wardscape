from collections.abc import Iterator

from wardscape.checks.base import Outcome, describe_source, explain_approval
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import find_write_paths
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Approval, ExternalInput, Trust


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for path in find_write_paths(graph):
        source, tool, target, trust = path.source, path.tool, path.target, path.source_trust
        if trust is Trust.TRUSTED:
            continue
        route = (
            f"{describe_source(source)} can influence writes to '{target.name}' "
            f"through '{tool.name}'"
        )
        approval, clause = explain_approval(path.approval)
        if approval is Status.PASS:
            status, message = Status.PASS, f"{route}, and {clause}."
        elif trust is None:
            missing = "the trust level" if isinstance(source, ExternalInput) else "who controls it"
            status, message = Status.UNKNOWN, f"{route}, but {missing} is not known."
        else:
            status, message = approval, f"{route}, and {clause}."
        yield Outcome(
            status,
            target.id,
            message,
            path.steps,
            fixes=(
                Fix(
                    node_id=tool.id,
                    source=path.agent.id,
                    attribute="approval",
                    value=Approval.HUMAN.value,
                ),
            ),
        )
