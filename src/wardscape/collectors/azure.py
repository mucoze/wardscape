"""Read Azure AI Foundry accounts, projects, deployments and agents from a resource group.

Also reads the content filter policies, network settings, diagnostic settings and Defender for AI
settings of each account and the role assignments of the identities that agents run as. Every call
is a read-only `GET`. Responses also carry endpoints, tags, network addresses, log destinations,
instructions, server URLs, headers and tokens; only the fields that the mapping needs are copied
into records, and responses are never logged. azure-identity is an optional dependency and
is imported only by the transport that signs requests. The specification is
docs/specs/azure-foundry-collector.md.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, cast
from urllib.parse import parse_qsl, urlsplit

from pydantic import ValidationError

from wardscape.collectors.azure_definition import FIELDS, Definition, read_definition
from wardscape.collectors.azure_roles import Grant, access_on, read_assignments
from wardscape.collectors.azure_settings import (
    DEFENDER_MODEL,
    Reading,
    defender_state,
    key_access,
    network_exposure,
    request_logging,
)
from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    AgentMemory,
    AIApplication,
    Approval,
    ExternalInput,
    Identity,
    KnowledgeSource,
    McpServer,
    McpTransport,
    MemoryScope,
    ModelDeployment,
    NetworkExposure,
    Node,
    Provenance,
    Tool,
    Trust,
)
from wardscape.model.snapshot import CollectionGap, Snapshot

INSTALL_HINT = "the Azure AI Foundry collector needs azure-identity: install wardscape[azure]"
MAX_RESOURCES = 500
MANAGEMENT_HOST = "management.azure.com"
MANAGEMENT_SCOPE = "https://management.azure.com/.default"
FOUNDRY_SCOPE = "https://ai.azure.com/.default"
ARM_VERSION = "2025-06-01"
ROLES_VERSION = "2022-04-01"
MONITOR_VERSION = "2021-05-01-preview"
AGENTS_VERSION = "v1"
_PAGE_SIZE = 100
_TIMEOUT_SECONDS = 30

NOT_STATED = "not stated in the Foundry configuration"
FILTERS_UNREAD = "content filter policies could not be read"
NO_POLICY = "the deployment names no content filter policy"
UNLISTED_POLICY = "the content filter policy is not listed"
PARTIAL_POLICY = "the content filter policy does not state both prompt attack filters"
SCOPES_DIFFER = "agents use the memory store with different scopes"
UNKNOWN_SCOPE = "the memory scope is a template that is not understood"
INDEX_CONTENT = "the documents of the index are not read"
TOOL_EFFECT = "the effect of the tool is not stated"
OVER_LIMIT = f"more than {MAX_RESOURCES} resources of this kind; the rest was not collected"
ODD_NAME = "a resource name of an unexpected shape was skipped"
FOREIGN_LINK = "a page link to another host was not followed"

_SUBSCRIPTION = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_GROUP = re.compile(r"[A-Za-z0-9._()-]{1,90}")
_ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{1,62}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_GUID = _SUBSCRIPTION
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]+")


class ApiError(Exception):
    """A request failed. Only the status is kept: the message of Azure can repeat input."""

    def __init__(self, http_status: int, status: str = "") -> None:
        super().__init__(f"{http_status} {status}".strip())
        self.http_status = http_status
        self.status = status


class Transport(Protocol):
    """Sends `GET` requests. It has no other method, so no collector code can change a resource."""

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any: ...


class _AzureTransport:
    def __init__(self) -> None:
        try:
            from azure.identity import DefaultAzureCredential  # pyright: ignore
        except ImportError as error:
            raise CollectionError(INSTALL_HINT) from error
        self._credential: Any = DefaultAzureCredential()

    def _token(self, host: str) -> str:
        from azure.core.exceptions import ClientAuthenticationError  # pyright: ignore

        scope = MANAGEMENT_SCOPE if host == MANAGEMENT_HOST else FOUNDRY_SCOPE
        try:
            return str(self._credential.get_token(scope).token)
        except ClientAuthenticationError as error:
            # The type name says what failed. The message can repeat tenant and file details.
            raise CollectionError(f"no usable credentials: {type(error).__name__}") from error

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        import requests  # pyright: ignore[reportMissingTypeStubs]

        try:
            response = requests.get(
                f"https://{host}{path}",
                params=dict(params),
                headers={"Authorization": f"Bearer {self._token(host)}"},
                timeout=_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
        except requests.RequestException as error:
            raise CollectionError(f"cannot reach Azure: {type(error).__name__}") from error
        if response.status_code >= 400:
            raise ApiError(response.status_code, _code_of(response))
        try:
            return response.json()
        except ValueError as error:
            raise CollectionError("a response of Azure is not JSON") from error


def _code_of(response: Any) -> str:
    """The `error.code` of a failed response, such as AuthorizationFailed; never its message."""
    try:
        body = response.json()
    except ValueError:
        return ""
    error = cast(dict[str, Any], body).get("error") if isinstance(body, dict) else None
    code = cast(dict[str, Any], error).get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and re.fullmatch(r"[A-Za-z_]{1,60}", code) else ""


@dataclass(frozen=True)
class FoundryAgent:
    key: str
    name: str
    identity: str | None
    # The deployment key that the definition names, when it is a deployment of the same account.
    deployment: str | None
    # `<account>/<project>`, which scopes the knowledge and memory of the project.
    project: str = ""
    definition: Definition = field(default_factory=Definition)


@dataclass(frozen=True)
class Deployment:
    key: str
    name: str
    rai_policy: str | None = None
    # Whether `properties.model.format` is OpenAI, the model family Defender for AI inspects.
    azure_openai: bool = False


# Whether a policy blocks prompt attacks, and why that is not known when it is None.
FilterState = tuple[bool | None, str | None]


@dataclass(frozen=True)
class Estate:
    account: str
    agents: tuple[FoundryAgent, ...] = ()
    deployments: tuple[Deployment, ...] = ()
    # The content filter policies of the account by name, or None if they could not be read.
    policies: Mapping[str, FilterState] | None = None
    # Settings of the account that apply to each of its deployments (sections 4 and 15 to 17).
    key_access: Reading[bool] = (None, None)
    exposure: Reading[NetworkExposure] = (None, None)
    logging: Reading[bool] = (None, None)
    defender: Reading[bool] = (None, None)


@dataclass(frozen=True)
class Roles:
    """The role assignments of one principal, and why they may be incomplete."""

    grants: tuple[Grant, ...] = ()
    reasons: tuple[str, ...] = ()


class AzureFoundryCollector:
    def __init__(
        self,
        subscription: str,
        resource_group: str,
        accounts: Sequence[str] = (),
        transport: Transport | None = None,
        collected_at: datetime | None = None,
        max_resources: int = MAX_RESOURCES,
    ) -> None:
        if not _SUBSCRIPTION.fullmatch(subscription):
            raise CollectionError("a subscription id must be a GUID")
        if not _GROUP.fullmatch(resource_group):
            raise CollectionError("a resource group must look like my-group")
        if not all(_ACCOUNT.fullmatch(item) for item in accounts):
            raise CollectionError("an account must look like my-foundry-account")
        self._subscription = subscription
        self._group = resource_group
        self._accounts = frozenset(accounts)
        self._transport = transport
        self._collected_at = collected_at
        self._max_resources = max_resources

    def collect(self) -> Snapshot:
        transport = self._transport or _AzureTransport()
        base = (
            f"/subscriptions/{self._subscription}/resourceGroups/{self._group}"
            "/providers/Microsoft.CognitiveServices/accounts"
        )
        lister = _Lister(transport, self._max_resources)
        found = lister.arm(base, "accounts", f"azure/{self._group}/accounts")
        if found is None:
            raise CollectionError("the accounts of the resource group could not be read")
        estates: list[Estate] = []
        readable = 0
        for item in found:
            name = item.get("name")
            if not isinstance(name, str) or not _ACCOUNT.fullmatch(name):
                lister.gap(f"azure/{self._group}/accounts", ODD_NAME)
                continue
            if item.get("kind") != "AIServices" or (self._accounts and name not in self._accounts):
                continue
            properties = _object(item.get("properties"))
            reader = _AccountReader(lister, f"{base}/{name}", name)
            reader.read()
            readable += reader.readable
            estates.append(
                Estate(
                    name,
                    tuple(reader.agents),
                    tuple(reader.deployments),
                    reader.policies,
                    key_access=key_access(item.get("properties")),
                    exposure=network_exposure(properties),
                    logging=reader.logging,
                    defender=reader.defender,
                )
            )
        if estates and not readable:
            raise CollectionError("no resource kind could be read in any account")
        principals = sorted(
            {
                agent.identity
                for estate in estates
                for agent in estate.agents
                if agent.identity is not None and _GUID.fullmatch(agent.identity)
            }
        )
        roles: dict[str, Roles] = {}
        for principal in principals:
            found = lister.arm(
                f"/subscriptions/{self._subscription}/resourceGroups/{self._group}"
                "/providers/Microsoft.Authorization/roleAssignments",
                "roleAssignments",
                f"identity/{_slug(principal)}.roles",
                {"api-version": ROLES_VERSION, "$filter": f"assignedTo('{principal}')"},
            )
            if found is not None:
                grants, reasons = read_assignments(found, self._subscription, self._group)
                roles[principal] = Roles(tuple(grants), tuple(sorted(reasons)))
        return to_snapshot(
            estates,
            tuple(lister.gaps),
            source=f"azure:{self._group}",
            collected_at=self._collected_at or datetime.now(UTC),
            roles=roles,
        )


class _Lister:
    def __init__(self, transport: Transport, limit: int) -> None:
        self.transport = transport
        self.limit = limit
        self.gaps: list[CollectionGap] = []

    def gap(self, scope: str, reason: str) -> None:
        self.gaps.append(CollectionGap(scope=scope, reason=reason))

    def _get(
        self, host: str, path: str, params: Mapping[str, str], kind: str, scope: str
    ) -> dict[str, Any] | None:
        try:
            page = self.transport.get(host, path, params)
        except ApiError as error:
            if error.http_status == 401:
                raise CollectionError(f"{kind}.list: the credentials were refused") from error
            self.gap(scope, f"{kind}.list failed: {error.http_status} {error.status}".strip())
            return None
        return _object(page)

    def _more(
        self, found: list[dict[str, Any]], body: dict[str, Any], field: str, scope: str
    ) -> bool:
        """Adds a page; True when the limit is reached."""
        entries = body.get(field, [])
        for entry in cast(list[Any], entries) if isinstance(entries, list) else []:
            if isinstance(entry, dict):
                found.append(cast(dict[str, Any], entry))
        if len(found) > self.limit:
            self.gap(scope, OVER_LIMIT)
            del found[self.limit :]
            return True
        return False

    def arm(
        self,
        path: str,
        kind: str,
        scope: str,
        params: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]] | None:
        """All items of a management list call, or None after a gap that names the operation."""
        found: list[dict[str, Any]] = []
        params = dict(params or {"api-version": ARM_VERSION})
        while True:
            body = self._get(MANAGEMENT_HOST, path, params, kind, scope)
            if body is None:
                return None
            if self._more(found, body, "value", scope):
                return found
            link = body.get("nextLink")
            if not isinstance(link, str) or not link:
                return found
            parts = urlsplit(link)
            if parts.scheme != "https" or parts.hostname != MANAGEMENT_HOST:
                self.gap(scope, FOREIGN_LINK)
                return found
            path, params = parts.path, dict(parse_qsl(parts.query))

    def agents(self, host: str, path: str, scope: str) -> list[dict[str, Any]] | None:
        found: list[dict[str, Any]] = []
        params = {"api-version": AGENTS_VERSION, "limit": str(_PAGE_SIZE)}
        while True:
            body = self._get(host, path, params, "agents", scope)
            if body is None:
                return None
            if self._more(found, body, "data", scope):
                return found
            last = body.get("last_id")
            if body.get("has_more") is not True or not isinstance(last, str) or not last:
                return found
            params = {**params, "after": last}


class _AccountReader:
    def __init__(self, lister: _Lister, path: str, account: str) -> None:
        self.lister = lister
        self.path = path
        self.account = account
        self.readable = 0
        self.agents: list[FoundryAgent] = []
        self.deployments: list[Deployment] = []
        self.policies: dict[str, FilterState] | None = None
        self.logging: Reading[bool] = (None, None)
        self.defender: Reading[bool] = (None, None)

    def read(self) -> None:
        scope = f"azure/{self.account}"
        deployments = self.lister.arm(
            f"{self.path}/deployments", "deployments", f"{scope}/deployments"
        )
        if deployments is not None:
            self.readable += 1
        for item in deployments or ():
            self.deployment(item)
        # A policy list alone maps to nothing, so it does not count as a readable kind.
        policies = self.lister.arm(
            f"{self.path}/raiPolicies", "raiPolicies", f"{scope}/raiPolicies"
        )
        if policies is not None:
            self.policies = {}
            for item in policies:
                name = item.get("name")
                if isinstance(name, str):
                    self.policies[name] = filter_state(_object(item.get("properties")))
        # These settings only describe deployments, so an account without any needs neither call.
        if self.deployments:
            self.logging = request_logging(
                self.lister.arm(
                    f"{self.path}/providers/Microsoft.Insights/diagnosticSettings",
                    "diagnosticSettings",
                    f"{scope}/diagnosticSettings",
                    {"api-version": MONITOR_VERSION},
                )
            )
            self.defender = defender_state(
                self.lister.arm(
                    f"{self.path}/defenderForAISettings",
                    "defenderForAISettings",
                    f"{scope}/defenderForAISettings",
                )
            )
        projects = self.lister.arm(f"{self.path}/projects", "projects", f"{scope}/projects")
        if projects is not None:
            self.readable += 1
        for item in projects or ():
            self.project(item)

    def deployment(self, item: dict[str, Any]) -> None:
        name = item.get("name")
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            self.lister.gap(f"azure/{self.account}/deployments", ODD_NAME)
            return
        properties = _object(item.get("properties"))
        model = _object(properties.get("model"))
        label = model.get("name")
        model_format = model.get("format")
        policy = properties.get("raiPolicyName")
        self.deployments.append(
            Deployment(
                key=f"{self.account}/{name}",
                name=label if isinstance(label, str) and label else name,
                rai_policy=policy if isinstance(policy, str) and policy else None,
                azure_openai=isinstance(model_format, str) and model_format.casefold() == "openai",
            )
        )

    def project(self, item: dict[str, Any]) -> None:
        name = _project_name(item.get("name"), self.account)
        if name is None:
            self.lister.gap(f"azure/{self.account}/projects", ODD_NAME)
            return
        principal = _object(item.get("identity")).get("principalId")
        project_identity = principal if isinstance(principal, str) else None
        agents = self.lister.agents(
            f"{self.account}.services.ai.azure.com",
            f"/api/projects/{name}/agents",
            f"azure/{self.account}/agents/{name}",
        )
        if agents is not None:
            self.readable += 1
        known = {deployment.key for deployment in self.deployments}
        for agent in agents or ():
            agent_name = agent.get("name")
            if not isinstance(agent_name, str) or not _NAME.fullmatch(agent_name):
                self.lister.gap(f"azure/{self.account}/agents/{name}", ODD_NAME)
                continue
            own = _object(agent.get("instance_identity")).get("principal_id")
            latest = _object(_object(agent.get("versions")).get("latest"))
            definition = latest.get("definition")
            model = _object(definition).get("model")
            deployment = f"{self.account}/{model}" if isinstance(model, str) else None
            self.agents.append(
                FoundryAgent(
                    key=f"{self.account}/{name}/{agent_name}",
                    name=agent_name,
                    identity=own if isinstance(own, str) else project_identity,
                    deployment=deployment if deployment in known else None,
                    project=f"{self.account}/{name}",
                    definition=read_definition(definition, self.lister.limit),
                )
            )


def _object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _project_name(value: object, account: str) -> str | None:
    """The name of a project of `account`, or None when it has another shape.

    A live subscription names a project `<account>/<project>`, while Microsoft's REST examples show
    `<project>` alone, so both are read. The agent endpoint and the ids take `<project>`. Azure
    resource names ignore case, so the account part is compared without it.
    """
    if not isinstance(value, str):
        return None
    parent, slash, own = value.rpartition("/")
    if slash and parent.casefold() != account.casefold():
        return None
    return own if _NAME.fullmatch(own) else None


def _filter(filters: list[dict[str, Any]], name: str) -> bool | None:
    """True if every entry of the filter blocks, False if one does not, None if none is stated."""
    entries = [entry for entry in filters if entry.get("name") == name]
    if any(entry.get("enabled") is False or entry.get("blocking") is False for entry in entries):
        return False
    if entries and all(
        entry.get("enabled") is True and entry.get("blocking") is True for entry in entries
    ):
        return True
    return None


def filter_state(properties: dict[str, Any]) -> FilterState:
    """Whether a content filter policy blocks direct (Jailbreak) and indirect prompt attacks."""
    listed = properties.get("contentFilters")
    filters = [
        _object(entry) for entry in (cast(list[Any], listed) if isinstance(listed, list) else [])
    ]
    states = [_filter(filters, "Jailbreak"), _filter(filters, "Indirect Attack")]
    if False in states:
        return False, None
    if all(states):
        return True, None
    return None, PARTIAL_POLICY


def _combine(states: Sequence[FilterState]) -> FilterState:
    """One policy that does not block makes the deployment unfiltered for some of its calls."""
    if any(value is False for value, _ in states):
        return False, None
    unknown = [reason for value, reason in states if value is None]
    if unknown:
        return None, unknown[0]
    return True, None


def _policy(estate: Estate, name: str | None) -> FilterState:
    if estate.policies is None:
        return None, FILTERS_UNREAD
    if name is None:
        return None, NO_POLICY
    return estate.policies.get(name, (None, UNLISTED_POLICY))


def _slug(text: str) -> str:
    return _UNSAFE.sub("-", text).strip("-")[:100] or "unnamed"


def to_snapshot(
    estates: Sequence[Estate],
    read_gaps: Sequence[CollectionGap],
    source: str,
    collected_at: datetime,
    roles: Mapping[str, Roles] | None = None,
) -> Snapshot:
    builder = _Builder(read_gaps)
    for estate in estates:
        builder.estate(estate)
    builder.memory_scopes()
    builder.roles(estates, roles or {})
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


class _Builder:
    def __init__(self, read_gaps: Sequence[CollectionGap]) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, EdgeKind], Edge] = {}
        self.gaps: dict[str, CollectionGap] = {gap.scope: gap for gap in read_gaps}
        self.provenance = Provenance.OBSERVED
        # The scopes each memory store is used with, by node id.
        self.scopes: dict[str, set[MemoryScope | None]] = {}

    def add(self, node: Node) -> str:
        self.nodes.setdefault(node.id, node)
        return node.id

    def link(
        self,
        source_id: str,
        target: str,
        kind: EdgeKind,
        approval: Approval | None = None,
        access: AccessLevel | None = None,
    ) -> None:
        self.edges.setdefault(
            (source_id, target, kind),
            Edge(
                source=source_id,
                target=target,
                kind=kind,
                provenance=self.provenance,
                approval=approval,
                access=access,
            ),
        )

    def gap(self, node_id: str, name: str, reason: str) -> None:
        scope = f"{node_id}.{name}"
        self.gaps.setdefault(scope, CollectionGap(scope=scope, reason=reason))

    def estate(self, estate: Estate) -> None:
        provenance = self.provenance
        application = self.add(
            AIApplication(
                id=f"app/{estate.account}", name=f"foundry-{estate.account}", provenance=provenance
            )
        )
        for deployment in estate.deployments:
            # Every policy that applies to calls of the deployment: its own and its agents'.
            states = [_policy(estate, deployment.rai_policy)]
            states.extend(
                _policy(estate, agent.definition.rai_policy)
                for agent in estate.agents
                if agent.deployment == deployment.key and agent.definition.rai_policy is not None
            )
            blocks, reason = _combine(states)
            keyed, key_reason = estate.key_access
            exposure, exposure_reason = estate.exposure
            logged, logging_reason = estate.logging
            protected, protection_reason = estate.defender
            if protected is True and not deployment.azure_openai:
                protected, protection_reason = None, DEFENDER_MODEL
            model_id = self.add(
                ModelDeployment(
                    id=f"model/{deployment.key}",
                    name=deployment.name,
                    provenance=provenance,
                    key_access_enabled=keyed,
                    prompt_attack_filter=blocks,
                    network_exposure=exposure,
                    request_logging=logged,
                    threat_protection=protected,
                )
            )
            if reason is not None:
                self.gap(model_id, "prompt_attack_filter", reason)
            for name, value, why in (
                ("key_access_enabled", keyed, key_reason),
                ("network_exposure", exposure, exposure_reason),
                ("request_logging", logged, logging_reason),
                ("threat_protection", protected, protection_reason),
            ):
                if value is None:
                    self.gap(model_id, name, why or NOT_STATED)
        for agent in estate.agents:
            agent_id = self.add(
                Agent(id=f"agent/{agent.key}", name=agent.name, provenance=provenance)
            )
            self.link(application, agent_id, EdgeKind.CONTAINS)
            for name in ("users", "inputs"):
                self.gap(agent_id, name, NOT_STATED)
            self.gap(agent_id, "guardrail", NOT_STATED)
            if agent.deployment is not None:
                self.link(agent_id, f"model/{agent.deployment}", EdgeKind.USES_MODEL)
            else:
                self.gap(agent_id, "models", NOT_STATED)
            if agent.identity is not None and _GUID.fullmatch(agent.identity):
                identity = self.add(
                    Identity(
                        id=f"identity/{_slug(agent.identity)}",
                        name=agent.identity,
                        provenance=provenance,
                    )
                )
                self.link(agent_id, identity, EdgeKind.RUNS_AS)
            else:
                self.gap(agent_id, "identity", NOT_STATED)
            self.definition(agent, agent_id)

    def definition(self, agent: FoundryAgent, agent_id: str) -> None:
        provenance = self.provenance
        definition = agent.definition
        for name in FIELDS:
            if name in definition.gaps:
                self.gap(agent_id, name, "; ".join(sorted(definition.gaps[name])))
        for label, listed in definition.servers.items():
            server = self.add(
                McpServer(
                    id=f"mcp/{agent.key}/{label}",
                    name=label,
                    provenance=provenance,
                    transport=McpTransport.REMOTE,
                )
            )
            if not listed:
                self.gap(server, "provides", "the definition lists no tools of the server")
        for record in definition.tools:
            tool = self.add(
                Tool(
                    id=f"tool/{agent.key}/{record.slot}",
                    name=record.name,
                    provenance=provenance,
                    origin=record.origin,
                    effect=record.effect,
                    caller_authentication=record.caller_authentication,
                )
            )
            self.link(agent_id, tool, EdgeKind.CAN_INVOKE, approval=record.approval)
            if record.server is not None:
                self.link(f"mcp/{agent.key}/{record.server}", tool, EdgeKind.PROVIDES)
            for name in ("reads", "writes", "sends_to"):
                self.gap(tool, name, NOT_STATED)
            if record.effect is None:
                self.gap(tool, "effect", TOOL_EFFECT)
            for name, reason in record.gaps:
                self.gap(tool, name, reason)
        for knowledge in definition.knowledge:
            index = self.add(
                KnowledgeSource(
                    id=f"index/{agent.project}/{knowledge.slot}",
                    name=knowledge.name,
                    provenance=provenance,
                )
            )
            self.link(agent_id, index, EdgeKind.RETRIEVES_FROM)
            self.gap(index, "content", INDEX_CONTENT)
        if definition.web:
            web = self.add(
                ExternalInput(
                    id="input/web-search",
                    name="web search results",
                    provenance=provenance,
                    trust=Trust.UNTRUSTED,
                )
            )
            self.link(agent_id, web, EdgeKind.INGESTS)
        for memory in definition.memories:
            memory_id = f"memory/{agent.project}/{memory.store}"
            self.scopes.setdefault(memory_id, set()).add(memory.scope)
            self.add(AgentMemory(id=memory_id, name=memory.store, provenance=provenance))
            # The tool searches the store and updates it after a conversation.
            self.link(agent_id, memory_id, EdgeKind.READS_MEMORY)
            self.link(agent_id, memory_id, EdgeKind.WRITES_MEMORY)

    def memory_scopes(self) -> None:
        """A store keeps a scope only when every agent uses it with that one scope."""
        for memory_id, scopes in self.scopes.items():
            if len(scopes) > 1:
                self.gap(memory_id, "scope", SCOPES_DIFFER)
                continue
            (scope,) = scopes
            if scope is None:
                self.gap(memory_id, "scope", UNKNOWN_SCOPE)
                continue
            node = self.nodes[memory_id]
            self.nodes[memory_id] = node.model_copy(update={"scope": scope})

    def roles(self, estates: Sequence[Estate], roles: Mapping[str, Roles]) -> None:
        for principal, found in roles.items():
            identity = f"identity/{_slug(principal)}"
            if identity not in self.nodes:
                continue
            for estate in estates:
                for deployment in estate.deployments:
                    name = deployment.key.split("/", 1)[1]
                    reached, access = access_on(found.grants, estate.account, name)
                    if reached:
                        self.link(
                            identity,
                            f"model/{deployment.key}",
                            EdgeKind.HAS_ROLE_ON,
                            access=access,
                        )
            if found.reasons:
                scope = f"{identity}.roles"
                reasons = list(found.reasons)
                if scope in self.gaps:
                    reasons.insert(0, self.gaps[scope].reason)
                self.gaps[scope] = CollectionGap(scope=scope, reason="; ".join(reasons))
