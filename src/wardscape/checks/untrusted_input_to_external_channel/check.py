from collections.abc import Iterator

from wardscape.checks.base import Outcome, describe_source, explain_approval, unknown_trust
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import find_readable_stores, find_send_paths
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Approval, Sensitivity, Trust


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for path in find_send_paths(graph):
        source, agent, tool, target = path.source, path.agent, path.tool, path.target
        stores = [
            store
            for store in find_readable_stores(graph, agent)
            if store.sensitivity is not Sensitivity.PUBLIC
        ]
        if path.source_trust is Trust.TRUSTED or not stores:
            continue
        known = [store for store in stores if store.sensitivity is not None]
        names = ", ".join(f"'{store.name}'" for store in known or stores)
        route = (
            f"{describe_source(source)} can influence what '{agent.name}' sends to '{target.name}' "
            f"through '{tool.name}', and the agent can read {names}"
        )
        unknowns = [
            label
            for label, is_unknown in (
                (unknown_trust(source), path.source_trust is None),
                ("the sensitivity of the data", not known),
                ("who approves calls", path.approval is None),
                ("whether recipients are restricted", target.recipients_restricted is None),
            )
            if is_unknown
        ]
        approval, clause = explain_approval(path.approval)
        if approval is Status.PASS:
            status, message = Status.PASS, f"{route}, and {clause}."
        elif target.recipients_restricted is True:
            status, message = Status.PASS, f"{route}, but recipients are restricted."
        elif unknowns:
            status, message = Status.UNKNOWN, f"{route}. Not known: {'; '.join(unknowns)}."
        else:
            status = Status.FAIL
            message = f"{route}. {clause.capitalize()}, and recipients are not restricted."
        yield Outcome(
            status,
            target.id,
            message,
            path.steps,
            fixes=(
                Fix(
                    node_id=tool.id,
                    source=agent.id,
                    attribute="approval",
                    value=Approval.HUMAN.value,
                ),
                Fix(node_id=target.id, attribute="recipients_restricted", value=True),
            ),
        )
