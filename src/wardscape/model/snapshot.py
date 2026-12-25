"""The versioned contract between collection and analysis."""

from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from wardscape.model.edges import ALLOWED_ENDPOINTS, Edge, EdgeKind
from wardscape.model.nodes import Node

_APPROVAL_KINDS = frozenset({EdgeKind.CAN_INVOKE, EdgeKind.DELEGATES_TO})


# A gap `<server>.tool_effects` says that what every tool provided by the server reads, writes and
# sends is not listed; the graph reads it as the gaps `reads`, `writes` and `sends_to` of each tool,
# so that a server of 300 tools gives one gap in the report.
TOOL_EFFECTS_FIELD = "tool_effects"


class CollectionGap(BaseModel):
    """Something a collector tried to read and could not."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scope: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class Snapshot(BaseModel):
    """Metadata describing an AI estate at one point in time.

    Snapshots must not contain prompts, document contents or secret values.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["0.8"]
    collected_at: AwareDatetime
    source: str = Field(min_length=1)
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    gaps: tuple[CollectionGap, ...] = ()

    @model_validator(mode="after")
    def check_references(self) -> Self:
        kinds: dict[str, str] = {}
        for node in self.nodes:
            if node.id in kinds:
                raise ValueError(f"duplicate node id: {node.id}")
            kinds[node.id] = node.kind

        seen: set[tuple[str, str, EdgeKind]] = set()
        provided: set[str] = set()
        for edge in self.edges:
            label = f"{edge.source} -{edge.kind}-> {edge.target}"
            key = (edge.source, edge.target, edge.kind)
            if key in seen:
                raise ValueError(f"duplicate edge: {label}")
            seen.add(key)
            for endpoint in (edge.source, edge.target):
                if endpoint not in kinds:
                    raise ValueError(f"edge refers to unknown node {endpoint}: {label}")
            if edge.access is not None and edge.kind is not EdgeKind.HAS_ROLE_ON:
                raise ValueError(f"access is only valid for has_role_on: {label}")
            if edge.approval is not None and edge.kind not in _APPROVAL_KINDS:
                raise ValueError(f"approval is only valid for can_invoke and delegates_to: {label}")
            if (
                edge.acts_with_caller_identity is not None
                and edge.kind is not EdgeKind.DELEGATES_TO
            ):
                raise ValueError(
                    f"acts_with_caller_identity is only valid for delegates_to: {label}"
                )
            sources, targets = ALLOWED_ENDPOINTS[edge.kind]
            if kinds[edge.source] not in sources or kinds[edge.target] not in targets:
                raise ValueError(
                    f"edge kind {edge.kind} cannot connect "
                    f"{kinds[edge.source]} to {kinds[edge.target]}: {label}"
                )
            if edge.kind is EdgeKind.PROVIDES:
                if edge.target in provided:
                    raise ValueError(f"tool has more than one providing server: {edge.target}")
                provided.add(edge.target)
        return self
