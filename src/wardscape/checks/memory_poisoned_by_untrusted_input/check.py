from collections.abc import Iterator

from wardscape.checks.base import Outcome, describe_source, unknown_trust
from wardscape.graph.builder import SecurityGraph
from wardscape.graph.paths import find_memory_paths
from wardscape.model.finding import Fix, Status
from wardscape.model.nodes import Trust


def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
    for path in find_memory_paths(graph):
        source, writer, memory = path.source, path.writer, path.memory
        if path.source_trust is Trust.TRUSTED:
            continue
        readers = ", ".join(f"'{reader.name}'" for reader in path.readers)
        route = (
            f"{describe_source(source)} can reach '{memory.name}' through '{writer.name}', "
            f"and it is read in later runs by {readers}"
        )
        if memory.separates_untrusted_content is True:
            status, message = Status.PASS, f"{route}; the memory keeps untrusted content apart."
        elif path.source_trust is None:
            status = Status.UNKNOWN
            message = f"{route}, but {unknown_trust(source)} is not known."
        elif memory.separates_untrusted_content is None:
            status = Status.UNKNOWN
            message = f"{route}. It is not known whether the memory keeps untrusted content apart."
        else:
            status = Status.FAIL
            message = f"{route}, and the memory does not keep untrusted content apart."
        yield Outcome(
            status,
            memory.id,
            message,
            path.steps,
            fixes=(Fix(node_id=memory.id, attribute="separates_untrusted_content", value=True),),
        )
