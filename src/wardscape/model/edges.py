"""Relationships between resources."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from wardscape.model.nodes import AccessLevel, Approval, Provenance


class EdgeKind(StrEnum):
    CONTAINS = "contains"
    CAN_USE = "can_use"
    USES_MODEL = "uses_model"
    CAN_INVOKE = "can_invoke"
    RETRIEVES_FROM = "retrieves_from"
    INGESTS = "ingests"
    RUNS_AS = "runs_as"
    HAS_ROLE_ON = "has_role_on"
    READS = "reads"
    WRITES = "writes"
    SENDS_TO = "sends_to"
    PROVIDES = "provides"
    DELEGATES_TO = "delegates_to"
    READS_MEMORY = "reads_memory"
    WRITES_MEMORY = "writes_memory"


class Edge(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    kind: EdgeKind
    provenance: Provenance
    access: AccessLevel | None = Field(
        default=None, description="Access granted by a has_role_on relationship."
    )
    approval: Approval | None = Field(
        default=None, description="Who decides whether a call may run, outside the model."
    )
    acts_with_caller_identity: bool | None = Field(
        default=None,
        description=(
            "Whether the target of a delegates_to relationship works with the permissions of "
            "the end user (true) or with its own identity (false)."
        ),
    )


# Node kinds allowed as the source and the target of each relationship.
ALLOWED_ENDPOINTS: dict[EdgeKind, tuple[frozenset[str], frozenset[str]]] = {
    EdgeKind.CONTAINS: (frozenset({"ai_application"}), frozenset({"agent"})),
    EdgeKind.CAN_USE: (frozenset({"user_group"}), frozenset({"agent"})),
    EdgeKind.USES_MODEL: (frozenset({"agent"}), frozenset({"model_deployment"})),
    EdgeKind.CAN_INVOKE: (frozenset({"agent"}), frozenset({"tool"})),
    EdgeKind.RETRIEVES_FROM: (frozenset({"agent"}), frozenset({"knowledge_source"})),
    EdgeKind.INGESTS: (
        frozenset({"agent", "knowledge_source"}),
        frozenset({"external_input", "data_store"}),
    ),
    EdgeKind.RUNS_AS: (frozenset({"agent", "tool"}), frozenset({"identity"})),
    # A role on a tool is access to the code that runs it, such as a Lambda function.
    EdgeKind.HAS_ROLE_ON: (
        frozenset({"identity", "user_group"}),
        frozenset(
            {"business_system", "data_store", "knowledge_source", "model_deployment", "tool"}
        ),
    ),
    EdgeKind.READS: (frozenset({"tool"}), frozenset({"business_system", "data_store"})),
    EdgeKind.WRITES: (frozenset({"tool"}), frozenset({"business_system", "data_store"})),
    EdgeKind.SENDS_TO: (frozenset({"tool"}), frozenset({"external_destination"})),
    EdgeKind.PROVIDES: (frozenset({"mcp_server"}), frozenset({"tool"})),
    EdgeKind.DELEGATES_TO: (frozenset({"agent"}), frozenset({"agent"})),
    EdgeKind.READS_MEMORY: (frozenset({"agent"}), frozenset({"agent_memory"})),
    EdgeKind.WRITES_MEMORY: (frozenset({"agent"}), frozenset({"agent_memory"})),
}
