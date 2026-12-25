"""Typed resources that can appear in a snapshot.

Security attributes default to ``None``, which means "not known". Rules must report
``UNKNOWN`` for such values and never treat them as safe.
"""

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Provenance(StrEnum):
    """How a fact was established."""

    OBSERVED = "observed"
    DECLARED = "declared"
    INFERRED = "inferred"


class Trust(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Sensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"


class TenantIsolation(StrEnum):
    ENFORCED = "enforced"
    NOT_ENFORCED = "not_enforced"
    SINGLE_TENANT = "single_tenant"


class AccessLevel(StrEnum):
    READ = "read"
    WRITE = "write"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return list(AccessLevel).index(self)


class Approval(StrEnum):
    """Who decides whether a call of a tool may run, outside the model."""

    HUMAN = "human"
    NONE = "none"
    MODEL = "model"
    SOME_CALLS = "some_calls"


class ToolEffect(StrEnum):
    READ = "read"
    WRITE = "write"
    IRREVERSIBLE = "irreversible"
    CODE_EXECUTION = "code_execution"


class FileAccess(StrEnum):
    """Which files the code of a tool may change."""

    NONE = "none"
    LIMITED = "limited"
    FULL = "full"


class NetworkAccess(StrEnum):
    """Whether the code of a tool may open network connections."""

    BLOCKED = "blocked"
    RESTRICTED = "restricted"
    OPEN = "open"


class NetworkExposure(StrEnum):
    """Who can reach an endpoint over the network."""

    PUBLIC = "public"
    RESTRICTED = "restricted"
    PRIVATE = "private"


class ToolOrigin(StrEnum):
    """Who controls the code, description and results of a tool."""

    APPLICATION = "application"
    PLATFORM = "platform"
    THIRD_PARTY = "third_party"
    USERS = "users"


class McpTransport(StrEnum):
    """How an agent host reaches an MCP server."""

    LOCAL_PROCESS = "local_process"
    REMOTE = "remote"
    IN_PROCESS = "in_process"


class MemoryScope(StrEnum):
    """Whose runs can read what one run writes to the memory."""

    SESSION = "session"
    USER = "user"
    TENANT = "tenant"
    SHARED = "shared"


class NodeBase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    provenance: Provenance


class AIApplication(NodeBase):
    kind: Literal["ai_application"] = "ai_application"


class Agent(NodeBase):
    kind: Literal["agent"] = "agent"
    audit_logging: bool | None = Field(
        default=None,
        description="Whether tool calls are logged with the agent, the user and the outcome.",
    )


class ModelDeployment(NodeBase):
    kind: Literal["model_deployment"] = "model_deployment"
    prompt_attack_filter: bool | None = Field(
        default=None,
        description="Whether a filter for direct and indirect prompt attacks blocks requests.",
    )
    key_access_enabled: bool | None = Field(
        default=None,
        description="Whether clients can authenticate with a shared key instead of an identity.",
    )
    network_exposure: NetworkExposure | None = Field(
        default=None,
        description=(
            "Who can reach the endpoint that serves the deployment. public: any address. "
            "restricted: only public address ranges or virtual networks that the configuration "
            "lists, and private endpoints. private: no public address, only private endpoints "
            "and services of the platform that the configuration trusts."
        ),
    )
    request_logging: bool | None = Field(
        default=None,
        description=(
            "Whether the platform that serves the deployment records each request, with its "
            "time, operation and outcome, in a log that the team keeps."
        ),
    )
    threat_protection: bool | None = Field(
        default=None,
        description=(
            "Whether a threat detection service outside the application inspects requests to "
            "the deployment and raises alerts on attacks such as jailbreaks and credential theft."
        ),
    )


class Tool(NodeBase):
    kind: Literal["tool"] = "tool"
    effect: ToolEffect | None = None
    origin: ToolOrigin | None = Field(
        default=None,
        description=(
            "Who controls the code, description and results of the tool: the team that runs "
            "the application, the model or agent platform, another party, or users of the "
            "application."
        ),
    )
    per_user_authorization: bool | None = Field(
        default=None,
        description="Whether each call is checked against the permissions of the end user.",
    )
    file_access: FileAccess | None = Field(
        default=None, description="Which files the code of the tool can change."
    )
    network_access: NetworkAccess | None = Field(
        default=None, description="Whether the code of the tool can open network connections."
    )
    call_logging: bool | None = Field(
        default=None,
        description=(
            "Whether each call of the tool is logged with its caller and outcome, outside the "
            "agent, such as by the gateway in front of it."
        ),
    )

    caller_authentication: bool | None = Field(
        default=None,
        description=(
            "Whether a call must carry the credentials of its caller and the caller must be "
            "allowed to use the tool, checked outside the tool and the model, such as by the "
            "gateway in front of it. False means anyone who can reach the tool can call it. "
            "Leave it out if callers authenticate but nothing known restricts who may call."
        ),
    )

    @model_validator(mode="after")
    def check_boundary(self) -> Self:
        if self.effect is not ToolEffect.CODE_EXECUTION and (
            self.file_access is not None or self.network_access is not None
        ):
            raise ValueError("file_access and network_access need effect code_execution")
        return self


class McpServer(NodeBase):
    kind: Literal["mcp_server"] = "mcp_server"
    origin: ToolOrigin | None = Field(
        default=None,
        description="Who controls the code, tool descriptions and results of the server.",
    )
    transport: McpTransport | None = Field(
        default=None, description="How the agent host reaches the server."
    )
    caller_authentication: bool | None = Field(
        default=None,
        description=(
            "Whether a connection must present credentials of its caller, checked by the server."
        ),
    )
    version_pinned: bool | None = Field(
        default=None,
        description=(
            "Whether the exact server version or digest is fixed, so that a changed "
            "description or tool cannot appear unnoticed."
        ),
    )


class AgentMemory(NodeBase):
    kind: Literal["agent_memory"] = "agent_memory"
    scope: MemoryScope | None = Field(
        default=None, description="Whose runs can read what one run writes."
    )
    tenant_isolation: TenantIsolation | None = Field(
        default=None,
        description=(
            "Whether reads are limited to the caller's tenant, enforced outside the model. "
            "Use single_tenant if the memory only ever holds one tenant's content."
        ),
    )
    per_user_authorization: bool | None = Field(
        default=None,
        description="Whether reads are limited to what the end user may read.",
    )
    separates_untrusted_content: bool | None = Field(
        default=None,
        description=(
            "Whether content from untrusted inputs is kept apart or labeled when written, "
            "so that the application can treat it differently after it is read."
        ),
    )
    sensitivity: Sensitivity | None = None
    retention_limited: bool | None = Field(
        default=None, description="Whether entries expire or the memory is bounded in size."
    )


class KnowledgeSource(NodeBase):
    kind: Literal["knowledge_source"] = "knowledge_source"
    key_access_enabled: bool | None = Field(
        default=None,
        description="Whether clients can authenticate with a shared key instead of an identity.",
    )
    tenant_isolation: TenantIsolation | None = Field(
        default=None,
        description=(
            "Whether retrieval is limited to the caller's tenant, enforced outside the model. "
            "Use single_tenant if the source only ever holds one tenant's content."
        ),
    )
    per_user_authorization: bool | None = Field(
        default=None,
        description="Whether results are limited to what the end user may read.",
    )
    separates_untrusted_content: bool | None = Field(
        default=None,
        description=(
            "Whether content from untrusted inputs is kept apart or labeled at indexing time, "
            "so that the application can treat it differently after retrieval."
        ),
    )


class DataStore(NodeBase):
    kind: Literal["data_store"] = "data_store"
    sensitivity: Sensitivity | None = None


class Identity(NodeBase):
    kind: Literal["identity"] = "identity"


class UserGroup(NodeBase):
    kind: Literal["user_group"] = "user_group"


class ExternalInput(NodeBase):
    kind: Literal["external_input"] = "external_input"
    trust: Trust | None = None


class BusinessSystem(NodeBase):
    kind: Literal["business_system"] = "business_system"


class ExternalDestination(NodeBase):
    kind: Literal["external_destination"] = "external_destination"
    recipients_restricted: bool | None = Field(
        default=None,
        description="Whether recipients are limited to an allowlist enforced outside the model.",
    )


Node = Annotated[
    AIApplication
    | Agent
    | ModelDeployment
    | Tool
    | McpServer
    | AgentMemory
    | KnowledgeSource
    | DataStore
    | Identity
    | UserGroup
    | ExternalInput
    | BusinessSystem
    | ExternalDestination,
    Field(discriminator="kind"),
]
