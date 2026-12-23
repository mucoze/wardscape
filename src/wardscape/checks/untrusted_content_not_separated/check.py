from collections import defaultdict
from collections.abc import Iterator

from wardscape.checks.base import Outcome
from wardscape.graph.builder import SecurityGraph
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import ExternalInput, KnowledgeSource, Trust


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    retrieved = {edge.target for edge in graph.edges_of(EdgeKind.RETRIEVES_FROM)}
    inputs: defaultdict[str, list[ExternalInput]] = defaultdict(list)
    for edge in graph.edges_of(EdgeKind.INGESTS):
        node = graph.nodes[edge.target]
        if isinstance(node, ExternalInput) and node.trust is not Trust.TRUSTED:
            inputs[edge.source].append(node)

    for source in graph.nodes_of(KnowledgeSource):
        if source.id not in retrieved or not inputs[source.id]:
            continue
        untrusted = [item for item in inputs[source.id] if item.trust is Trust.UNTRUSTED]
        names = ", ".join(f"'{item.name}'" for item in untrusted or inputs[source.id])
        if source.separates_untrusted_content is True:
            status, message = Status.PASS, f"'{source.name}' separates content from {names}."
        elif not untrusted:
            status = Status.UNKNOWN
            message = f"'{source.name}' indexes {names}, whose trust level is not known."
        elif source.separates_untrusted_content is None:
            status = Status.UNKNOWN
            message = f"It is not known whether '{source.name}' separates content from {names}."
        else:
            status = Status.FAIL
            message = f"'{source.name}' mixes untrusted content from {names} with other content."
        yield Outcome(
            status,
            source.id,
            message,
            fixes=(Fix(node_id=source.id, attribute="separates_untrusted_content", value=True),),
        )
