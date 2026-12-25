"""Turn Amazon Bedrock resources into a snapshot.

A collector fills the records below from its source, such as a CloudFormation template. The mapping
reads only these records, so that every source of Bedrock resources gives the same snapshot.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.collectors.iam import (
    FunctionStatement,
    Reason,
    Statement,
    Target,
    TargetKind,
    evaluate,
    role_statements,
)
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    AIApplication,
    Approval,
    DataStore,
    ExternalInput,
    Identity,
    KnowledgeSource,
    ModelDeployment,
    Node,
    Provenance,
    Tool,
    ToolEffect,
    ToolOrigin,
    Trust,
)
from wardscape.model.snapshot import CollectionGap, Snapshot

# Reasons for gaps. They name no value from the source.
NOT_STATED = "not stated in the Bedrock configuration"
UNRESOLVED = "set when the configuration is deployed"
OUTSIDE = "refers to a resource outside the collected configuration"
COLLABORATORS_NOT_READ = "the collaborators of an agent are not read; a manifest states them"
UNKNOWN_SOURCE_TYPE = "this type of data source is not collected"
APPLICATION_RUNS_CALLS = "the application runs the calls"

UNKNOWN_SIGNATURE = "this kind of built-in action group is not mapped"
OTHER_ACCOUNT = "the function belongs to another AWS account"
UNKNOWN_TARGET_TYPE = "this type of gateway target is not mapped"
API_NOT_READ = "the API that the schema of the target describes is not read"
TARGET_EFFECT = "what the gateway target does is not read"
GATEWAY_CALLS = "the gateway calls the target with the caller's credentials or states no identity"
RUNTIME_TOOLS = (
    "the tools of a runtime are in its code, and AWS does not record which gateways it calls; "
    "a manifest states them"
)
RUNTIME_KNOWLEDGE = "the code of the runtime is not read"
RUNTIME_GUARDRAIL = "the guardrails of a runtime are chosen in its code, which is not read"
OTHER_ACCOUNT_TARGET = "the target belongs to another AWS account"
POLICY_ENGINE_UNKNOWN = "policy engine: mode not known"
GATEWAY_CALLERS = "AWS does not record which runtimes call the gateway; a manifest states them"
HARNESS_TOOLS = (
    "the tools of the harness configuration are linked, but InvokeHarness callers can replace "
    "tools and allowedTools for each call, so they are not the complete tool set"
)
HARNESS_NO_RUNTIME = "the harness names no AgentCore runtime, so it cannot be linked to an agent"
UNKNOWN_MEMORY_TYPE = "this type of agent memory is not mapped"
MEMORY_ID = (
    "the application chooses the memoryId of each call, which decides whose sessions share "
    "the summaries"
)
RUNTIME_MEMORY = (
    "the code of the runtime chooses the AgentCore memory it reads and writes, which is not read; "
    "a manifest states it"
)
NO_NETWORK_SETTING = (
    "Bedrock has no network setting for a model: conditions such as aws:SourceVpce in IAM and "
    "organization policies decide which networks may call it, and they are not read"
)

# The only memory type of Bedrock agents: a summary of each session, loaded into later sessions
# that the caller gives the same memoryId.
SESSION_SUMMARY = "SESSION_SUMMARY"

_THIRD_PARTY_SOURCES = frozenset(
    {"CONFLUENCE", "SHAREPOINT", "SALESFORCE", "ONEDRIVE", "GOOGLE_DRIVE"}
)

# A data source of a managed knowledge base has this type and names its connector in its
# parameters. Each connector maps like the data source type it names below; the AWS guide spells
# the web crawler and Google Drive two ways. A connector missing below keeps the managed type,
# which the mapping turns into a gap.
MANAGED_CONNECTOR = "MANAGED_KNOWLEDGE_BASE_CONNECTOR"
_MANAGED_CONNECTORS = {
    "S3": "S3",
    "WEB": "WEB",
    "WEB_CRAWLER": "WEB",
    "CONFLUENCE": "CONFLUENCE",
    "SHAREPOINT": "SHAREPOINT",
    "SALESFORCE": "SALESFORCE",
    "ONEDRIVE": "ONEDRIVE",
    "GOOGLEDRIVE": "GOOGLE_DRIVE",
    "GOOGLE_DRIVE": "GOOGLE_DRIVE",
}

# Built-in action groups. The code interpreter runs inside Bedrock; the others return control to
# the application. A user input group lets the agent ask the user and adds no tool.
USER_INPUT = "AMAZON.UserInput"
CODE_INTERPRETER = "AMAZON.CodeInterpreter"
_SIGNATURE_EFFECTS = {
    CODE_INTERPRETER: ToolEffect.CODE_EXECUTION,
    "ANTHROPIC.Bash": ToolEffect.CODE_EXECUTION,
    "ANTHROPIC.Computer": ToolEffect.CODE_EXECUTION,
    # It changes files but does not run them.
    "ANTHROPIC.TextEditor": ToolEffect.WRITE,
}


def approval_of(confirmations: list[Any]) -> Approval | None:
    """Who approves the calls of a group of functions, from their confirmation settings.

    A function without a setting needs no confirmation, as Bedrock documents.
    """
    values = ["DISABLED" if value is None else value for value in confirmations]
    if not values or any(value not in {"ENABLED", "DISABLED"} for value in values):
        return None
    confirmed = values.count("ENABLED")
    if confirmed == len(values):
        return Approval.HUMAN
    return Approval.SOME_CALLS if confirmed else Approval.NONE


def managed_source_type(connector: object) -> str:
    """The type of data source that a connector of a managed knowledge base maps like."""
    if isinstance(connector, str):
        return _MANAGED_CONNECTORS.get(connector, MANAGED_CONNECTOR)
    return MANAGED_CONNECTOR


def hosts_of(urls: Iterable[Any]) -> tuple[str, ...]:
    """The host names of URLs, without paths or queries, which can hold tokens."""
    hosts: set[str] = set()
    for url in urls:
        if not isinstance(url, str):
            continue
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if host:
            hosts.add(host)
    return tuple(sorted(hosts))


class RefKind(StrEnum):
    KEY = "key"
    EXTERNAL = "external"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class Ref:
    """A reference to another resource.

    ``KEY`` names a record of the same collection. ``EXTERNAL`` holds an id, name or ARN of a
    resource that was not collected. ``UNRESOLVED`` means the value is only known at deployment.
    """

    kind: RefKind
    value: str = ""

    @classmethod
    def key(cls, value: str) -> "Ref":
        return cls(RefKind.KEY, value)

    @classmethod
    def external(cls, value: str) -> "Ref":
        return cls(RefKind.EXTERNAL, value)

    @classmethod
    def unresolved(cls) -> "Ref":
        return cls(RefKind.UNRESOLVED)


@dataclass(frozen=True)
class ActionGroup:
    name: str
    # The built-in action group that the group extends, such as AMAZON.CodeInterpreter.
    signature: str | None = None
    # Who decides whether a call runs; None when the source does not say.
    approval: Approval | None = None
    # The function that runs the calls. None when no function is named.
    executor: Ref | None = None
    returns_control: bool = False


@dataclass(frozen=True)
class Arn:
    """The ARN of a collected resource, as policies name it."""

    value: str
    # True when partition, region or account are placeholders that a template leaves open.
    open_environment: bool = False


_PROFILE_PREFIXES = frozenset({"us", "eu", "apac", "global", "us-gov", "jp", "au", "ca"})


def model_arn_text(model: str, partition: str, region: str, account: str) -> str:
    """The ARN that policies name for a model: an inference profile or a foundation model."""
    if model.startswith("arn:"):
        return model
    if model.split(".", 1)[0] in _PROFILE_PREFIXES:
        return f"arn:{partition}:bedrock:{region}:{account}:inference-profile/{model}"
    return f"arn:{partition}:bedrock:{region}::foundation-model/{model}"


_FUNCTION_ARN = re.compile(r"(arn:[^:]+:lambda:[^:]+:[^:]+:function:[^:]+)(?::[^:]+)?")


def function_arn_text(value: str) -> str | None:
    """The ARN that policies name for a function, without its version or alias, or None."""
    match = _FUNCTION_ARN.fullmatch(value)
    return match.group(1) if match else None


@dataclass(frozen=True)
class BedrockAgent:
    key: str
    name: str
    model: Ref | None = None
    model_arn: Arn | None = None
    role: Ref | None = None
    # None means that the agent has no guardrail.
    guardrail: Ref | None = None
    # None means that the list itself is only known at deployment.
    action_groups: tuple[ActionGroup, ...] | None = ()
    knowledge_bases: tuple[Ref, ...] | None = ()
    has_collaborators: bool = False
    # The memory types that the agent enables; empty when it keeps nothing between sessions, None
    # when the types are only known at deployment.
    memory_types: tuple[str, ...] | None = ()
    # An AgentCore runtime: its code, not its configuration, chooses tools, knowledge, guardrails,
    # memory and collaborators, so each is unknown. `inbound` is how callers authenticate, JWT or
    # IAM.
    runtime: bool = False
    inbound: str | None = None
    # None means that it is not known whether the calls of the agent are logged.
    audit_logging: bool | None = None
    # Settings of the region that serves the model of a Bedrock agent; None when not known. A
    # runtime's code chooses its model and the service behind it, so a runtime leaves them None.
    model_request_logging: bool | None = None
    model_threat_protection: bool | None = None


@dataclass(frozen=True)
class GatewayTarget:
    name: str
    # The `targetType` of AgentCore, such as LAMBDA or MCP_SERVER.
    target_type: str
    # The function that a LAMBDA target calls.
    executor: Ref | None = None
    # Whether the party that runs the target is the one that runs the gateway: the runtime or
    # server is in the collected account. None when the target could not be read.
    owned: bool | None = None
    # Identities that the gateway uses to call the target.
    identities: tuple[Ref, ...] = ()


@dataclass(frozen=True)
class Gateway:
    key: str
    # The `authorizerType` of the gateway and the mode of its policy engine; None when the
    # gateway has no policy engine.
    authorizer: str | None = None
    policy_engine: str | None = None
    targets: tuple[GatewayTarget, ...] = ()
    # Whether its data events log each call of its targets with the caller and the outcome.
    call_logging: bool | None = None


@dataclass(frozen=True)
class HarnessTool:
    """A tool of a harness: only its type, its name and the gateway that it names."""

    type: str
    name: str
    # The key of the collected gateway that `gatewayArn` names; None when it is not collected.
    gateway: str | None = None


@dataclass(frozen=True)
class Harness:
    """What a harness states about its tools. Prompts, headers, URLs and variables are not kept."""

    key: str
    name: str
    arn: str
    version: str
    # The key of the agent of the runtime behind the harness; None when it names none.
    runtime: str | None
    tools: tuple[HarnessTool, ...] = ()
    # The `allowedTools` selectors; empty when the harness states none.
    allowed_tools: tuple[str, ...] = ()
    # Why a part of the configuration was not read, such as a tool name of the wrong shape.
    unread: tuple[str, ...] = ()


@dataclass(frozen=True)
class BedrockKnowledgeBase:
    key: str
    name: str
    arn: Arn | None = None


@dataclass(frozen=True)
class BedrockDataSource:
    key: str
    name: str
    knowledge_base: Ref
    # None when the type is only known at deployment.
    source_type: str | None
    hosts: tuple[str, ...] = ()
    bucket: Ref | None = None
    # The ARN that policies name for a bucket that the source gives only by name, when the
    # partition is open, as in a template.
    bucket_arn: Arn | None = None


@dataclass(frozen=True)
class BedrockGuardrail:
    key: str
    prompt_attack_filter: bool | None


@dataclass(frozen=True)
class LambdaFunction:
    key: str
    role: Ref | None
    # Whether the function is in the template or account that holds the agents. A function in
    # another account may belong to another team, so it does not show who controls the tool.
    same_owner: bool = True
    # The ARN that policies name for the function, without a version or alias.
    arn: Arn | None = None


@dataclass(frozen=True)
class IamRole:
    key: str
    name: str


@dataclass(frozen=True)
class RolePolicy:
    """What the policies of a role state, read and dropped by a collector.

    ``reasons`` hold what the collector could not read. A permissions boundary hides what the role
    can really do, so it stops the evaluation (see docs/specs/iam-policies.md).
    """

    role: Ref
    statements: tuple[Statement, ...]
    reasons: tuple[Reason, ...] = ()
    # The ARN that function policies name the role by. None when its name is set at deployment.
    arn: Arn | None = None


@dataclass(frozen=True)
class FunctionPolicy:
    """What the resource policies of a function, its versions and its aliases state.

    Read and dropped by a collector, like ``RolePolicy``. ``arn`` is the ARN of the function
    without a version or alias, as its tool targets carry it. ``reasons`` say what could not be
    read; a function among the targets without a record has a policy that was not read at all.
    """

    arn: str
    statements: tuple[FunctionStatement, ...] = ()
    reasons: tuple[Reason, ...] = ()


@dataclass(frozen=True)
class Estate:
    """The Bedrock resources of one application, as read from one source."""

    application: str
    agents: tuple[BedrockAgent, ...] = ()
    knowledge_bases: tuple[BedrockKnowledgeBase, ...] = ()
    data_sources: tuple[BedrockDataSource, ...] = ()
    guardrails: tuple[BedrockGuardrail, ...] = ()
    functions: tuple[LambdaFunction, ...] = ()
    roles: tuple[IamRole, ...] = ()
    gateways: tuple[Gateway, ...] = ()
    harnesses: tuple[Harness, ...] = ()
    role_policies: tuple[RolePolicy, ...] = ()
    function_policies: tuple[FunctionPolicy, ...] = ()
    # ARNs of buckets that the data sources of a template name by a reference, by key.
    bucket_arns: tuple[tuple[str, Arn], ...] = ()
    # Gaps that the source found while reading, such as a transform that changes the resources.
    # A gap here replaces the one that the mapping would give for the same scope.
    gaps: tuple[CollectionGap, ...] = ()
    provenance: Provenance = Provenance.DECLARED


def to_snapshot(estate: Estate, source: str, collected_at: datetime) -> Snapshot:
    builder = _Builder(estate)
    builder.build()
    try:
        return Snapshot(
            schema_version="0.8",
            collected_at=collected_at,
            source=source,
            nodes=tuple(sorted(builder.nodes.values(), key=lambda node: node.id)),
            edges=tuple(builder.edges[key] for key in sorted(builder.edges)),
            gaps=tuple(builder.gaps[scope] for scope in sorted(builder.gaps)),
        )
    except ValidationError as error:
        raise CollectionError(describe_errors(error, "snapshot")) from error


def external_name(value: str) -> str:
    """The last part of an ARN, so that account ids and paths stay out of names."""
    if not value.startswith("arn:"):
        return value
    resource = value.split(":", 5)[-1]
    separator = "/" if "/" in resource else ":"
    return resource.rsplit(separator, 1)[-1] or value


class _Builder:
    def __init__(self, estate: Estate) -> None:
        self.estate = estate
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, EdgeKind], Edge] = {}
        self.provenance = estate.provenance
        self.gaps: dict[str, CollectionGap] = {gap.scope: gap for gap in estate.gaps}
        self.roles = {role.key: role for role in estate.roles}
        self.functions = {function.key: function for function in estate.functions}
        self.guardrails = {guardrail.key: guardrail for guardrail in estate.guardrails}
        self.knowledge_bases = {base.key: base for base in estate.knowledge_bases}
        self.policies = {policy.role: policy for policy in estate.role_policies}
        self.function_policies = {policy.arn: policy for policy in estate.function_policies}
        self.identity_refs: dict[str, Ref] = {}
        self.targets: dict[str, Target] = {}
        # Tools that a Lambda function runs, whether or not its ARN is known.
        self.function_tools: set[str] = set()
        # The agents that an identity serves, and the model and knowledge base nodes of each agent.
        self.identity_agents: dict[str, set[str]] = {}
        self.agent_nodes: dict[str, set[str]] = {}

    def build(self) -> None:
        self.collect_targets()
        application = self.add(
            AIApplication(
                id=f"app/{self.estate.application}",
                name=self.estate.application,
                provenance=self.provenance,
            )
        )
        for base in self.estate.knowledge_bases:
            self.add(
                KnowledgeSource(id=f"index/{base.key}", name=base.name, provenance=self.provenance)
            )
        for agent in self.estate.agents:
            self.agent(agent, application)
        for source in self.estate.data_sources:
            self.data_source(source)
        for gateway in self.estate.gateways:
            self.gateway(gateway)
        for harness in self.estate.harnesses:
            self.harness(harness)
        self.content_gaps()
        self.role_access()

    def add(self, node: Node) -> str:
        self.nodes.setdefault(node.id, node)
        return node.id

    def link(self, source: str, target: str, kind: EdgeKind, **attributes: object) -> None:
        edge = Edge.model_validate(
            {
                "source": source,
                "target": target,
                "kind": kind,
                "provenance": self.provenance,
                **attributes,
            }
        )
        self.edges.setdefault((source, target, kind), edge)

    def gap(self, node_id: str, field: str, reason: str) -> None:
        scope = f"{node_id}.{field}"
        self.gaps.setdefault(scope, CollectionGap(scope=scope, reason=reason))

    def agent(self, agent: BedrockAgent, application: str) -> None:
        agent_id = self.add(
            Agent(
                id=f"agent/{agent.key}",
                name=agent.name,
                provenance=self.provenance,
                audit_logging=agent.audit_logging,
            )
        )
        self.link(application, agent_id, EdgeKind.CONTAINS)
        if agent.runtime:
            self.runtime_gaps(agent, agent_id)
        self.gap(agent_id, "users", NOT_STATED)
        self.gap(agent_id, "inputs", NOT_STATED)
        if agent.has_collaborators:
            self.gap(agent_id, "delegates_to", COLLABORATORS_NOT_READ)

        model = self.model(agent, agent_id)
        self.link(agent_id, model, EdgeKind.USES_MODEL)
        nodes = self.agent_nodes.setdefault(agent.key, set())
        if not agent.runtime:
            nodes.add(model)

        if identity := self.identity(agent.role, agent_id):
            self.link(agent_id, identity, EdgeKind.RUNS_AS)
            self.identity_agents.setdefault(identity, set()).add(agent.key)

        if agent.action_groups is None:
            self.gap(agent_id, "tools", UNRESOLVED)
        for group in agent.action_groups or ():
            self.tool(agent, agent_id, group)

        if agent.knowledge_bases is None:
            self.gap(agent_id, "knowledge", UNRESOLVED)
        for reference in agent.knowledge_bases or ():
            if base := self.knowledge_base(reference, agent_id, "knowledge"):
                self.link(agent_id, base, EdgeKind.RETRIEVES_FROM)
                nodes.add(base)

        if not agent.runtime:
            self.memory(agent, agent_id)

    def runtime_gaps(self, agent: BedrockAgent, agent_id: str) -> None:
        if agent.inbound:
            reason = f"callers present {agent.inbound} credentials; who holds access is not stated"
            self.gap(agent_id, "users", reason)
        self.gap(agent_id, "tools", RUNTIME_TOOLS)
        self.gap(agent_id, "knowledge", RUNTIME_KNOWLEDGE)
        self.gap(agent_id, "guardrail", RUNTIME_GUARDRAIL)
        self.gap(agent_id, "delegates_to", RUNTIME_KNOWLEDGE)
        self.gap(agent_id, "reads_memory", RUNTIME_MEMORY)
        self.gap(agent_id, "writes_memory", RUNTIME_MEMORY)

    def memory(self, agent: BedrockAgent, agent_id: str) -> None:
        """The session summaries of an agent, which it writes after a session and reads later."""
        types = agent.memory_types
        if types is None or any(kind != SESSION_SUMMARY for kind in types):
            reason = UNRESOLVED if types is None else UNKNOWN_MEMORY_TYPE
            self.gap(agent_id, "reads_memory", reason)
            self.gap(agent_id, "writes_memory", reason)
        if not types or SESSION_SUMMARY not in types:
            return
        memory = self.add(
            AgentMemory(
                id=f"memory/{agent.key}",
                name=f"{agent.name} memory",
                provenance=self.provenance,
                # Bedrock deletes summaries after the storage days of the agent, at most 365, so
                # retention is bounded whatever the configuration sets.
                retention_limited=True,
            )
        )
        self.link(agent_id, memory, EdgeKind.READS_MEMORY)
        self.link(agent_id, memory, EdgeKind.WRITES_MEMORY)
        self.gap(memory, "scope", MEMORY_ID)

    def model(self, agent: BedrockAgent, agent_id: str) -> str:
        reference = agent.model
        if reference is None or reference.kind is not RefKind.EXTERNAL:
            self.gap(agent_id, "models", NOT_STATED if reference is None else UNRESOLVED)
            name = f"{agent.name} model"
        else:
            # One deployment per agent, so the name says which agent uses the model.
            name = f"{external_name(reference.value)} for {agent.name}"
        model = self.add(
            ModelDeployment(
                id=f"model/{agent.key}",
                name=name,
                provenance=self.provenance,
                prompt_attack_filter=(
                    None if agent.runtime else self.prompt_attack_filter(agent.guardrail, agent_id)
                ),
                request_logging=agent.model_request_logging,
                threat_protection=agent.model_threat_protection,
            )
        )
        if not agent.runtime:
            self.gap(model, "network_exposure", NO_NETWORK_SETTING)
        return model

    def prompt_attack_filter(self, reference: Ref | None, agent_id: str) -> bool | None:
        if reference is None:
            return False
        if reference.kind is RefKind.KEY and reference.value in self.guardrails:
            return self.guardrails[reference.value].prompt_attack_filter
        unresolved = reference.kind is RefKind.UNRESOLVED
        self.gap(agent_id, "guardrail", UNRESOLVED if unresolved else OUTSIDE)
        return None

    def identity(self, reference: Ref | None, owner: str) -> str | None:
        if reference is None:
            self.gap(owner, "identity", NOT_STATED)
            return None
        if reference.kind is RefKind.UNRESOLVED:
            self.gap(owner, "identity", UNRESOLVED)
            return None
        if reference.kind is RefKind.KEY and reference.value in self.roles:
            role = self.roles[reference.value]
            key, name = role.key, role.name
        elif reference.kind is RefKind.EXTERNAL:
            key = name = external_name(reference.value)
        else:
            self.gap(owner, "identity", OUTSIDE)
            return None
        identity = self.add(Identity(id=f"identity/{key}", name=name, provenance=self.provenance))
        self.identity_refs.setdefault(identity, reference)
        return identity

    def tool(self, agent: BedrockAgent, agent_id: str, group: ActionGroup) -> None:
        executor = group.executor
        function = self.functions.get(executor.value) if executor else None
        if executor is not None and executor.kind is not RefKind.KEY:
            function = None
        origin, unknown_origin = _origin(group, function)
        tool = self.add(
            Tool(
                id=f"tool/{agent.key}/{group.name}",
                name=group.name,
                provenance=self.provenance,
                effect=_SIGNATURE_EFFECTS.get(group.signature) if group.signature else None,
                origin=origin,
            )
        )
        self.link(agent_id, tool, EdgeKind.CAN_INVOKE, approval=group.approval)
        for field in ("reads", "writes", "sends_to"):
            self.gap(tool, field, NOT_STATED)
        if unknown_origin:
            self.gap(tool, "origin", unknown_origin)
        if group.signature and group.signature not in _SIGNATURE_EFFECTS:
            self.gap(tool, "effect", UNKNOWN_SIGNATURE)
        if group.signature == CODE_INTERPRETER:
            return
        if group.returns_control:
            self.gap(tool, "identity", APPLICATION_RUNS_CALLS)
            return
        if executor is not None:
            self.function_target(tool, executor)
        if function is not None:
            if identity := self.identity(function.role, tool):
                self.link(tool, identity, EdgeKind.RUNS_AS)
                self.identity_agents.setdefault(identity, set()).add(agent.key)
            return
        self.gap(tool, "identity", _missing_executor(executor))

    def gateway(self, gateway: Gateway) -> None:
        """Tools for the targets of a gateway. No agent invokes them until a manifest says so."""
        authorization = (
            f"gateway authorizer: {_AUTHORIZERS.get(gateway.authorizer or '', 'not stated')}; "
            f"{_policy_engine(gateway.policy_engine)}"
        )
        authenticated = _AUTHENTICATES.get(gateway.authorizer or "")
        for target in gateway.targets:
            executor = target.executor
            function = self.functions.get(executor.value) if executor else None
            if executor is not None and executor.kind is not RefKind.KEY:
                function = None
            origin, unknown_origin = _target_origin(target, function)
            tool = self.add(
                Tool(
                    id=f"tool/{gateway.key}/{target.name}",
                    name=target.name,
                    provenance=self.provenance,
                    origin=origin,
                    call_logging=gateway.call_logging,
                    caller_authentication=authenticated,
                )
            )
            if authenticated is None:
                reason = (
                    AUTHENTICATE_ONLY_REASON
                    if gateway.authorizer == "AUTHENTICATE_ONLY"
                    else AUTHORIZER_NOT_STATED
                )
                self.gap(tool, "caller_authentication", reason)
            for field in ("reads", "writes", "sends_to"):
                self.gap(tool, field, NOT_STATED)
            self.gap(tool, "callers", GATEWAY_CALLERS)
            self.gap(tool, "per_user_authorization", authorization)
            known = target.target_type in _TARGET_TYPES
            self.gap(tool, "effect", TARGET_EFFECT if known else UNKNOWN_TARGET_TYPE)
            if unknown_origin:
                self.gap(tool, "origin", unknown_origin)
            if target.target_type == "LAMBDA":
                self.function_target(tool, executor)
            references = list(target.identities)
            if function is not None and function.role is not None:
                references.append(function.role)
            linked = False
            for reference in references:
                if identity := self.identity(reference, tool):
                    self.link(tool, identity, EdgeKind.RUNS_AS)
                    linked = True
            if not linked:
                self.gap(tool, "identity", GATEWAY_CALLS)

    def harness(self, harness: Harness) -> None:
        """Link the agent of a harness to the tools that its configuration lists.

        Runs after the gateways, so that their tool nodes exist. The configuration is the default
        of InvokeHarness, not the complete tool set, so the agent keeps its `tools` gap.
        """
        problems = list(harness.unread)
        agent_id = f"agent/{harness.runtime}"
        if harness.runtime is None or agent_id not in self.nodes:
            self.gap(f"harness/{harness.key}", "tools", HARNESS_NO_RUNTIME)
            return
        self.gaps[f"{agent_id}.tools"] = CollectionGap(
            scope=f"{agent_id}.tools", reason=HARNESS_TOOLS
        )
        gateways = {gateway.key: gateway for gateway in self.estate.gateways}
        for tool in harness.tools:
            if tool.type == "agentcore_gateway":
                gateway = gateways.get(tool.gateway or "")
                if gateway is None:
                    problems.append(f"the gateway of tool {tool.name} is not collected")
                    continue
                names = [target.name for target in gateway.targets]
                chosen = _whole_targets(harness.allowed_tools, tool.name, names)
                if chosen is None:
                    problems.append(
                        f"allowedTools names part of a target of gateway tool {tool.name}"
                    )
                    continue
                for name in names:
                    tool_id = f"tool/{gateway.key}/{name}"
                    if name in chosen and tool_id in self.nodes:
                        self.link(agent_id, tool_id, EdgeKind.CAN_INVOKE)
                        self.gaps.pop(f"{tool_id}.callers", None)
            elif tool.type == "remote_mcp":
                if _may_select(harness.allowed_tools, tool.name):
                    self.remote_mcp(harness, agent_id, tool)
            else:
                problems.append(f"the tool {tool.name} of type {tool.type} is not mapped")
        if problems:
            self.gap(f"harness/{harness.key}", "tools", "; ".join(sorted(set(problems))))

    def remote_mcp(self, harness: Harness, agent_id: str, tool: HarnessTool) -> None:
        """A remote MCP server of a harness. Its URL, headers and authentication are dropped."""
        tool_id = self.add(
            Tool(
                id=f"tool/{harness.key}/{tool.name}",
                name=tool.name,
                provenance=self.provenance,
                origin=ToolOrigin.THIRD_PARTY,
            )
        )
        self.link(agent_id, tool_id, EdgeKind.CAN_INVOKE)
        for field in ("reads", "writes", "sends_to"):
            self.gap(tool_id, field, NOT_STATED)
        self.gap(tool_id, "effect", TARGET_EFFECT)
        self.gap(tool_id, "identity", NOT_STATED)

    def knowledge_base(self, reference: Ref, owner: str, field: str) -> str | None:
        if reference.kind is RefKind.KEY and reference.value in self.knowledge_bases:
            return f"index/{reference.value}"
        if reference.kind is RefKind.EXTERNAL:
            name = external_name(reference.value)
            base = self.add(
                KnowledgeSource(id=f"index/{name}", name=name, provenance=self.provenance)
            )
            self.gap(base, "content", OUTSIDE)
            if reference.value.startswith("arn:") and ":knowledge-base/" in reference.value:
                self.target(base, TargetKind.KNOWLEDGE_BASE, Arn(reference.value))
            return base
        self.gap(owner, field, UNRESOLVED if reference.kind is RefKind.UNRESOLVED else OUTSIDE)
        return None

    def data_source(self, source: BedrockDataSource) -> None:
        base = self.knowledge_base(
            source.knowledge_base, f"datasource/{source.key}", "knowledge_base"
        )
        if base is None:
            return
        if source.source_type is None:
            self.gap(base, "content", UNRESOLVED)
            return
        content: Node
        if source.source_type == "WEB":
            hosts = ", ".join(source.hosts) or source.name
            content = ExternalInput(
                id=f"input/{source.key}",
                name=f"web: {hosts}",
                provenance=self.provenance,
                trust=Trust.UNTRUSTED,
            )
        elif source.source_type in _THIRD_PARTY_SOURCES:
            content = ExternalInput(
                id=f"input/{source.key}",
                name=f"{source.source_type.lower().replace('_', ' ')}: {source.name}",
                provenance=self.provenance,
            )
        elif source.source_type == "S3":
            content = self.bucket(source)
        else:
            self.gap(base, "content", UNKNOWN_SOURCE_TYPE)
            return
        self.link(base, self.add(content), EdgeKind.INGESTS)

    def bucket(self, source: BedrockDataSource) -> DataStore:
        key, name = _bucket_key(source)
        return DataStore(id=f"store/{key}", name=name, provenance=self.provenance)

    def collect_targets(self) -> None:
        """The resources that policies can name, with their ARNs, by node id."""
        for base in self.estate.knowledge_bases:
            if base.arn is not None:
                self.target(f"index/{base.key}", TargetKind.KNOWLEDGE_BASE, base.arn)
        for agent in self.estate.agents:
            if agent.model_arn is not None:
                self.target(f"model/{agent.key}", TargetKind.MODEL, agent.model_arn)
        template_buckets = dict(self.estate.bucket_arns)
        for source in self.estate.data_sources:
            reference = source.bucket
            if source.source_type != "S3" or reference is None:
                continue
            key, _ = _bucket_key(source)
            if reference.kind is RefKind.EXTERNAL and source.bucket_arn is not None:
                self.target(f"store/{key}", TargetKind.BUCKET, source.bucket_arn)
            elif reference.kind is RefKind.EXTERNAL and reference.value.startswith("arn:"):
                self.target(f"store/{key}", TargetKind.BUCKET, Arn(reference.value))
            elif reference.kind is RefKind.KEY and reference.value in template_buckets:
                self.target(f"store/{key}", TargetKind.BUCKET, template_buckets[reference.value])

    def function_target(self, tool: str, executor: Ref | None) -> None:
        """Make the function that runs a tool a target, under the id of the tool."""
        self.function_tools.add(tool)
        if arn := self.function_arn(executor):
            self.target(tool, TargetKind.FUNCTION, arn)

    def function_arn(self, executor: Ref | None) -> Arn | None:
        if executor is None or executor.kind is RefKind.UNRESOLVED:
            return None
        function = self.functions.get(executor.value)
        if executor.kind is RefKind.KEY and function is not None and function.arn is not None:
            return function.arn
        # An account names a function by its ARN, also when the function could not be read.
        text = function_arn_text(executor.value)
        return Arn(text) if text else None

    def target(self, node_id: str, kind: TargetKind, arn: Arn) -> None:
        self.targets.setdefault(
            node_id, Target(node_id, kind, arn.value, open_environment=arn.open_environment)
        )

    def role_access(self) -> None:
        """Turn the policies of each identity into relationships, and a gap for what is open."""
        targets = tuple(
            target for node_id, target in sorted(self.targets.items()) if node_id in self.nodes
        )
        kinds = {target.kind for target in targets}
        functions = sorted({target.arn for target in targets if target.kind is TargetKind.FUNCTION})
        untargeted_tools = self.function_tools - self.targets.keys()
        tools_of = self.tools_of_identities()
        for identity, reference in sorted(self.identity_refs.items()):
            policy = self.policies.get(reference)
            if policy is None:
                self.gap(identity, "roles", NOT_STATED)
                continue
            reasons = set(policy.reasons)
            if Reason.BOUNDARY not in reasons:
                granted, why = self.function_grants(policy, functions)
                result = evaluate(policy.statements + granted, targets)
                reasons |= set(result.reasons) | why
                if TargetKind.BUCKET in kinds:
                    reasons.add(Reason.BUCKET_POLICY)
                agents = self.identity_agents.get(identity, set())
                tools = tools_of.get(identity, set())
                if self.untargeted(agents) or tools & untargeted_tools:
                    reasons.add(Reason.UNTARGETED)
                for grant in result.grants:
                    if not self.foreign(grant.node_id, agents, tools):
                        self.link(
                            identity, grant.node_id, EdgeKind.HAS_ROLE_ON, access=grant.access
                        )
            if reasons:
                self.gap(identity, "roles", "; ".join(sorted(reasons)))

    def function_grants(
        self, policy: RolePolicy, functions: list[str]
    ) -> tuple[tuple[Statement, ...], set[Reason]]:
        """The statements of the function policies that name a role, and what keeps them open."""
        statements: list[Statement] = []
        reasons: set[Reason] = set()
        arn = policy.arn
        for function in functions:
            found = self.function_policies.get(function)
            if found is None:
                reasons.add(Reason.FUNCTION_POLICY)
                continue
            reasons |= set(found.reasons)
            named, why = role_statements(
                found.statements,
                arn.value if arn else None,
                arn.open_environment if arn else False,
            )
            statements.extend(named)
            reasons |= why
        return tuple(statements), reasons

    def tools_of_identities(self) -> dict[str, set[str]]:
        """The tools that each identity uses: those that run as it and those its agents call.

        This is what identity_with_excess_access counts as needed on a tool.
        """
        sources: dict[str, set[str]] = {}
        calls: dict[str, set[str]] = {}
        for source, target, kind in self.edges:
            if kind is EdgeKind.RUNS_AS:
                sources.setdefault(target, set()).add(source)
            elif kind is EdgeKind.CAN_INVOKE:
                calls.setdefault(source, set()).add(target)
        tools: dict[str, set[str]] = {}
        for identity, members in sources.items():
            found = tools.setdefault(identity, set())
            for member in members:
                if isinstance(self.nodes[member], Tool):
                    found.add(member)
                found |= calls.get(member, set())
        return tools

    def foreign(self, node_id: str, agents: set[str], tools: set[str]) -> bool:
        """Whether a grant on a shared ARN belongs to a node that another agent or tool uses.

        The nodes of models are per agent, and a function can run several tools, but one ARN names
        them all. An identity that uses one of those nodes is linked to the nodes it uses only.
        """
        target = self.targets.get(node_id)
        if target is None:
            return False
        if target.kind is TargetKind.MODEL:
            own = {f"model/{key}" for key in agents}
        elif target.kind is TargetKind.FUNCTION:
            own = tools
        else:
            return False
        return node_id not in own and any(
            (other := self.targets.get(node)) is not None and other.arn == target.arn
            for node in own
        )

    def untargeted(self, agents: set[str]) -> bool:
        """Whether an agent uses a model, knowledge base or bucket that has no ARN to evaluate."""
        for key in agents:
            nodes = self.agent_nodes.get(key, set())
            stores = {
                edge.target
                for edge in self.edges.values()
                if edge.kind is EdgeKind.INGESTS
                and edge.source in nodes
                and edge.target.startswith("store/")
            }
            if any(node not in self.targets for node in nodes | stores):
                return True
        return False

    def content_gaps(self) -> None:
        """A knowledge base whose content no data source describes has a gap."""
        described = set(self.gaps)
        for node in self.nodes.values():
            if not isinstance(node, KnowledgeSource):
                continue
            ingests = any(
                edge.source == node.id and edge.kind is EdgeKind.INGESTS
                for edge in self.edges.values()
            )
            if not ingests and f"{node.id}.content" not in described:
                self.gap(node.id, "content", NOT_STATED)


_TARGET_TYPES = frozenset(
    {
        "LAMBDA",
        "API_GATEWAY",
        "AGENTCORE_RUNTIME",
        "MCP_SERVER",
        "PASSTHROUGH",
        "CONNECTOR",
        "HTTP_CONNECTOR",
        "OPEN_API_SCHEMA",
        "SMITHY_MODEL",
    }
)
_AUTHORIZERS = {
    "CUSTOM_JWT": "JWT",
    "AWS_IAM": "IAM",
    "NONE": "none",
    "AUTHENTICATE_ONLY": "authentication only",
}
# `AUTHENTICATE_ONLY` is left out on purpose: it makes no authorization decision, so any
# authenticated principal may call; see docs/specs/gateway-authorization.md.
_AUTHENTICATES = {"CUSTOM_JWT": True, "AWS_IAM": True, "NONE": False}
AUTHORIZER_NOT_STATED = "the gateway's inbound authorizer type is not stated or not known"
AUTHENTICATE_ONLY_REASON = (
    "the gateway authenticates callers but makes no authorization decision; a policy engine, an "
    "interceptor or the target may restrict them, and none is read"
)
_POLICY_ENGINES = {
    "ENFORCE": "policy engine enforces (policies not read)",
    "LOG_ONLY": "policy engine only logs",
}


def _policy_engine(mode: str | None) -> str:
    if mode is None:
        return "no policy engine"
    return _POLICY_ENGINES.get(mode, POLICY_ENGINE_UNKNOWN)


def _target_origin(
    target: GatewayTarget, function: LambdaFunction | None
) -> tuple[ToolOrigin | None, str | None]:
    """Who controls a gateway target, or why that is not known."""
    kind = target.target_type
    if kind == "LAMBDA":
        if function is not None:
            return (ToolOrigin.APPLICATION, None) if function.same_owner else (None, OTHER_ACCOUNT)
        return None, _missing_executor(target.executor)
    if kind == "API_GATEWAY":
        return ToolOrigin.APPLICATION, None
    if kind == "AGENTCORE_RUNTIME":
        if target.owned is None:
            return None, NOT_STATED
        return (ToolOrigin.APPLICATION, None) if target.owned else (None, OTHER_ACCOUNT_TARGET)
    if kind in {"MCP_SERVER", "PASSTHROUGH"}:
        if target.owned is None:
            return None, NOT_STATED
        return (ToolOrigin.APPLICATION if target.owned else ToolOrigin.THIRD_PARTY), None
    if kind in {"CONNECTOR", "HTTP_CONNECTOR"}:
        return ToolOrigin.THIRD_PARTY, None
    if kind in {"OPEN_API_SCHEMA", "SMITHY_MODEL"}:
        return None, API_NOT_READ
    return None, UNKNOWN_TARGET_TYPE


def _glob(text: str) -> bool:
    return any(char in text for char in "*?[")


def _whole_targets(allowed: Sequence[str], name: str, targets: Sequence[str]) -> set[str] | None:
    """The targets of gateway tool `name` that allowedTools selects, or None for a part of one.

    A selector for one tool of a target, or a glob that reaches into the tool part, selects part
    of a target, which a tool node cannot state: nothing is linked.
    """
    if not allowed:
        return set(targets)
    chosen: set[str] = set()
    partial = False
    for selector in allowed:
        if selector == "*" or selector == f"@{name}":
            return set(targets)
        if selector.startswith("@") and selector.endswith("/*") and _names(selector, name):
            return set(targets)
        if selector.startswith(f"@{name}/"):
            target, _, tool = selector[len(name) + 2 :].partition("___")
            if tool == "*" and target and not _glob(target):
                chosen.add(target)
            else:
                partial = True
        elif _selects_by_glob(selector, name):
            partial = True
    return None if partial else chosen & set(targets)


def _names(selector: str, name: str) -> bool:
    """Whether the tool-name part of a selector is `name` or a glob that matches it."""
    pattern = selector[1:].split("/", 1)[0]
    return pattern == name or (_glob(pattern) and fnmatchcase(name, pattern))


def _selects_by_glob(selector: str, name: str) -> bool:
    """Whether a selector with a glob in its tool-name part can match the tool `name`."""
    if not selector.startswith("@"):
        return False
    pattern = selector[1:].split("/", 1)[0]
    return _glob(pattern) and fnmatchcase(name, pattern)


def _may_select(allowed: Sequence[str], name: str) -> bool:
    """Whether any selector can select the configured tool `name`, whole or in part."""
    if not allowed:
        return True
    return any(
        selector == "*"
        or selector == f"@{name}"
        or selector.startswith(f"@{name}/")
        or _selects_by_glob(selector, name)
        for selector in allowed
    )


def _bucket_key(source: BedrockDataSource) -> tuple[str, str]:
    reference = source.bucket
    if reference is not None and reference.kind is RefKind.KEY:
        return reference.value, reference.value
    if reference is not None and reference.kind is RefKind.EXTERNAL:
        name = external_name(reference.value)
        return name, name
    return source.key, source.name


def _origin(
    group: ActionGroup, function: LambdaFunction | None
) -> tuple[ToolOrigin | None, str | None]:
    """Who controls an action group, or why that is not known."""
    if group.signature:
        return ToolOrigin.PLATFORM, None
    if group.returns_control:
        return ToolOrigin.APPLICATION, None
    if function is not None:
        return (ToolOrigin.APPLICATION, None) if function.same_owner else (None, OTHER_ACCOUNT)
    return None, _missing_executor(group.executor)


def _missing_executor(executor: Ref | None) -> str:
    if executor is None:
        return NOT_STATED
    if executor.kind is RefKind.UNRESOLVED:
        return UNRESOLVED
    return OUTSIDE
