"""Read Google Vertex AI reasoning engines, endpoints and models from a project.

The same run reads the MCP servers of Agent Registry, the Model Armor floor setting and the allow
policy of the project with the permissions of its roles. Every call is a read-only `GET`. Responses
also carry environment variables, secret references, descriptions, container images, storage URIs,
tool descriptions and policy conditions; only the fields that the mapping needs are copied into
records, and responses are never logged. google-auth is an optional dependency and is imported only
by the transport that signs requests. The specification is docs/specs/vertex-collector.md.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, cast

from pydantic import ValidationError

from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    AgentMemory,
    AIApplication,
    Identity,
    McpServer,
    McpTransport,
    ModelDeployment,
    Node,
    Provenance,
    Tool,
    ToolEffect,
)
from wardscape.model.snapshot import TOOL_EFFECTS_FIELD, CollectionGap, Snapshot

INSTALL_HINT = "the Vertex AI collector needs google-auth: install wardscape[gcp]"
MAX_RESOURCES = 500
MAX_ROLES = 100
_PAGE_SIZE = 100
_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_TIMEOUT_SECONDS = 30
_REGISTRY_HOST = "agentregistry.googleapis.com"
_MODEL_ARMOR_HOST = "modelarmor.googleapis.com"
_ASSET_HOST = "cloudasset.googleapis.com"
_IAM_HOST = "iam.googleapis.com"
_PROJECT_ASSET = "cloudresourcemanager.googleapis.com/Project"

NOT_STATED = "not stated in the Vertex AI configuration"
CODE_NOT_READ = "the code of the engine is not read"
MEMORY_USE = "how the code of the engine uses its memory bank is not read"
OVER_LIMIT = f"more than {MAX_RESOURCES} resources of this kind; the rest was not collected"
ODD_NAME = "a resource name of an unexpected shape was skipped"
BANKS_UNLISTED = (
    "a standalone Memory Bank appears in the reasoningEngines list only when the API returns it; "
    "no other call lists them, so a bank that the list leaves out was not collected"
)
TOOL_NOT_READ = "what the tool reads, writes or sends is not listed in Agent Registry"
NO_TOOLS = "Agent Registry lists no tools for this MCP server"

FLOOR_BLOCKS_GEMINI_ONLY = (
    "the Model Armor floor setting blocks prompt attacks only in calls of Gemini models, and "
    "whether this deployment serves one is not read"
)
FLOOR_BLOCKS_ENGINE = (
    "the Model Armor floor setting blocks prompt attacks in Gemini calls of the project, but the "
    "code of the engine chooses its model"
)
FLOOR_OFF_ENGINE = (
    "the Model Armor floor setting blocks no prompt attacks, but the code of the engine chooses "
    "its model and may call it in another project"
)
FLOOR_FILTER_UNSET = (
    "the Model Armor floor setting does not set the prompt injection filter at the project"
)
FLOOR_ODD = "the Model Armor floor setting has a field of an unexpected shape"

INHERITED = "grants inherited from a folder or the organization of the project are not read"
MAY_INCLUDE = "a grant to a group, a domain or a principal set may include the identity"
CONDITIONAL = "a grant with a condition is not evaluated"
ODD_ROLE = "a role of an unexpected name is not read"
ROLE_LIMIT = f"only the first {MAX_ROLES} roles were read"
UNCLASSIFIED = "a role holds a Vertex AI permission that is not classified"
NO_POLICY = "the allow policy of the project was not returned"
ENDPOINT_POLICIES = "the allow policies of single endpoints are not read"

# A project id, a location and a resource id become part of keys, ids and gap scopes, so only these
# shapes are accepted. Domain-scoped project ids hold a colon and are not.
_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
_LOCATION = re.compile(r"global|[a-z]+(-[a-z]+[0-9]+)?")
_ID = re.compile(r"[A-Za-z0-9_-]{1,100}")
_EMAIL = re.compile(r"[A-Za-z0-9._-]{1,100}@[A-Za-z0-9.-]{1,100}")
_PRINCIPAL = re.compile(r"agents\.global\.[A-Za-z0-9.-]+\.system\.id\.goog/resources/.+")
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]+")
# A role name from a policy becomes a request path, so it must have one of the three shapes that
# roles.get accepts and no other character. A role id may hold periods, so it must not start with
# one: a segment of only periods would move the request to another path.
_ROLE = re.compile(
    r"roles/[A-Za-z0-9_][A-Za-z0-9_.]{0,99}"
    r"|projects/[a-z0-9][a-z0-9-]{4,28}[a-z0-9]/roles/[A-Za-z0-9_][A-Za-z0-9_.]{0,63}"
    r"|organizations/[0-9]{1,20}/roles/[A-Za-z0-9_][A-Za-z0-9_.]{0,63}"
)

# Access that a permission gives on the model of an endpoint (`aiplatform.endpoints.<verb>`) or on
# a model without an endpoint (`aiplatform.models.<verb>`), from the permissions that Google's IAM
# reference lists for the Vertex AI roles. None: the verb acts on no existing deployment or model.
_VERBS: dict[str, AccessLevel | None] = {
    "get": AccessLevel.READ,
    "list": AccessLevel.READ,
    "predict": AccessLevel.READ,
    "explain": AccessLevel.READ,
    "getIamPolicy": AccessLevel.READ,
    "fetchPublisherModelConfig": AccessLevel.READ,
    "export": AccessLevel.READ,
    "update": AccessLevel.WRITE,
    "deploy": AccessLevel.WRITE,
    "undeploy": AccessLevel.WRITE,
    "delete": AccessLevel.WRITE,
    "upload": AccessLevel.WRITE,
    "setIamPolicy": AccessLevel.ADMIN,
    "create": None,
    "setPublisherModelConfig": None,
}
_PROJECT_ADMIN = "resourcemanager.projects.setIamPolicy"


class ApiError(Exception):
    """A request failed. Only the status is kept: the message of Google can repeat input."""

    def __init__(self, http_status: int, status: str = "") -> None:
        super().__init__(f"{http_status} {status}".strip())
        self.http_status = http_status
        self.status = status


class Transport(Protocol):
    """Sends `GET` requests. It has no other method, so no collector code can change a project."""

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any: ...


class _GoogleTransport:
    def __init__(self) -> None:
        try:
            import google.auth  # pyright: ignore[reportMissingTypeStubs]
            from google.auth.exceptions import (  # pyright: ignore[reportMissingTypeStubs]
                GoogleAuthError,
            )
            from google.auth.transport.requests import (  # pyright: ignore[reportMissingTypeStubs]
                AuthorizedSession,
            )
        except ImportError as error:
            raise CollectionError(INSTALL_HINT) from error
        try:
            credentials, _ = cast(Any, google.auth).default(scopes=[_SCOPE])
        except GoogleAuthError as error:
            # The type name says what failed. The message can repeat file paths.
            raise CollectionError(f"no usable credentials: {type(error).__name__}") from error
        self._session: Any = AuthorizedSession(credentials)

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        import requests  # pyright: ignore[reportMissingTypeStubs]

        try:
            response = self._session.get(
                f"https://{host}/v1/{path}", params=dict(params), timeout=_TIMEOUT_SECONDS
            )
        except requests.RequestException as error:
            raise CollectionError(f"cannot reach Google Cloud: {type(error).__name__}") from error
        if response.status_code >= 400:
            raise ApiError(response.status_code, _status_of(response))
        try:
            return response.json()
        except ValueError as error:
            raise CollectionError("a response of Google Cloud is not JSON") from error


def _status_of(response: Any) -> str:
    """The `error.status` of a failed response, such as PERMISSION_DENIED; never its message."""
    try:
        body = response.json()
    except ValueError:
        return ""
    error = cast(dict[str, Any], body).get("error") if isinstance(body, dict) else None
    status = cast(dict[str, Any], error).get("status") if isinstance(error, dict) else None
    return status if isinstance(status, str) and re.fullmatch(r"[A-Z_]{1,40}", status) else ""


def _failed(operation: str, error: ApiError) -> str:
    if error.http_status == 401:
        raise CollectionError(f"{operation}: the credentials were refused") from error
    return f"{operation} failed: {error.http_status} {error.status}".strip()


@dataclass(frozen=True)
class Engine:
    key: str
    name: str
    # The service account or agent identity that the engine runs as; None when not stated.
    identity: str | None
    # None when the engine has no memory bank.
    memory_retention_limited: bool | None
    has_memory: bool


@dataclass(frozen=True)
class MemoryBank:
    """A Memory Bank that no engine code runs: a reasoning engine with a bank and no `spec`."""

    key: str
    name: str
    retention_limited: bool


@dataclass(frozen=True)
class DeployedModel:
    key: str
    name: str
    service_account: str | None


@dataclass(frozen=True)
class RegistryTool:
    name: str
    effect: ToolEffect | None


@dataclass(frozen=True)
class RegistryServer:
    key: str
    name: str
    remote: bool
    tools: tuple[RegistryTool, ...]


@dataclass(frozen=True)
class Floor:
    """The Model Armor floor setting for Gemini calls: True blocks, False does not, None unknown."""

    blocks: bool | None
    # Why it is unknown; empty when it is known.
    reason: str = ""


@dataclass(frozen=True)
class Grants:
    """What the allow policy of the project gives one identity."""

    endpoints: AccessLevel | None = None
    models: AccessLevel | None = None
    # Why the grants above may be only a part; empty when they are complete.
    incomplete: frozenset[str] = field(default_factory=frozenset[str])


@dataclass(frozen=True)
class Estate:
    project: str
    engines: tuple[Engine, ...] = ()
    banks: tuple[MemoryBank, ...] = ()
    deployed_models: tuple[DeployedModel, ...] = ()
    gaps: tuple[CollectionGap, ...] = ()
    servers: tuple[RegistryServer, ...] = ()
    # Keys of models that no endpoint serves, with their names.
    unserved_models: tuple[tuple[str, str], ...] = ()
    floor: Floor | None = None
    # By identity, as the engine or the deployed model states it. None: the policy was not read.
    grants: Mapping[str, Grants] | None = None


class VertexCollector:
    def __init__(
        self,
        project: str,
        locations: Sequence[str],
        transport: Transport | None = None,
        collected_at: datetime | None = None,
        max_resources: int = MAX_RESOURCES,
    ) -> None:
        if not _PROJECT.fullmatch(project):
            raise CollectionError("a project id must look like my-project-123")
        self._locations = tuple(sorted(set(locations)))
        if not self._locations or not all(_LOCATION.fullmatch(item) for item in self._locations):
            raise CollectionError("a location must look like europe-west4 or global")
        self._project = project
        self._transport = transport
        self._collected_at = collected_at
        self._max_resources = max_resources

    def collect(self) -> Snapshot:
        transport = self._transport or _GoogleTransport()
        engines: list[Engine] = []
        banks: list[MemoryBank] = []
        deployed: list[DeployedModel] = []
        servers: list[RegistryServer] = []
        unserved: list[tuple[str, str]] = []
        gaps: list[CollectionGap] = []
        readable = 0
        for location in self._locations:
            reader = _Reader(transport, self._project, location, self._max_resources)
            reader.read()
            engines.extend(reader.engines)
            banks.extend(reader.banks)
            deployed.extend(reader.deployed)
            servers.extend(reader.servers)
            unserved.extend(reader.unserved)
            gaps.extend(reader.gaps)
            readable += reader.readable
        if not readable:
            raise CollectionError("no resource kind could be read in any location")
        floor = _read_floor(transport, self._project)
        identities = [engine.identity for engine in engines if engine.identity is not None]
        identities += [model.service_account for model in deployed if model.service_account]
        members = {value for value in identities if _member(value) is not None}
        grants = (
            _Policy(transport, self._project, self._max_resources).grants(members)
            if members
            else None
        )
        estate = Estate(
            self._project,
            tuple(engines),
            tuple(banks),
            tuple(deployed),
            tuple(gaps),
            tuple(servers),
            tuple(unserved),
            floor,
            grants,
        )
        return to_snapshot(
            estate,
            source=f"vertex:{self._project}:{','.join(self._locations)}",
            collected_at=self._collected_at or datetime.now(UTC),
        )


def _pages(
    transport: Transport,
    host: str,
    path: str,
    entries: str,
    limit: int,
    params: Mapping[str, str] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """All entries of a list call, and whether there were more than the limit."""
    found: list[dict[str, Any]] = []
    token = ""
    while True:
        query = {**(params or {}), "pageSize": str(_PAGE_SIZE)}
        if token:
            query["pageToken"] = token
        page = transport.get(host, path, query)
        body = cast(dict[str, Any], page) if isinstance(page, dict) else {}
        items = body.get(entries, [])
        for item in cast(list[Any], items) if isinstance(items, list) else []:
            if isinstance(item, dict):
                found.append(cast(dict[str, Any], item))
        if len(found) > limit:
            return found[:limit], True
        next_token = body.get("nextPageToken")
        if not isinstance(next_token, str) or not next_token:
            return found, False
        token = next_token


class _Reader:
    def __init__(self, transport: Transport, project: str, location: str, limit: int) -> None:
        self.transport = transport
        self.project = project
        self.location = location
        self.limit = limit
        self.engines: list[Engine] = []
        self.banks: list[MemoryBank] = []
        self.deployed: list[DeployedModel] = []
        self.servers: list[RegistryServer] = []
        self.unserved: list[tuple[str, str]] = []
        self.gaps: list[CollectionGap] = []
        # How many of the four resource kinds answered.
        self.readable = 0
        self.host = (
            "aiplatform.googleapis.com"
            if location == "global"
            else f"{location}-aiplatform.googleapis.com"
        )

    @property
    def parent(self) -> str:
        return f"projects/{self.project}/locations/{self.location}"

    def gap(self, kind: str, reason: str) -> None:
        scope = f"vertex/{self.project}/{self.location}/{kind}"
        self.gaps.append(CollectionGap(scope=scope, reason=reason))

    def read(self) -> None:
        # Display names of models by id, and the name of every model of the list.
        names: dict[str, str] = {}
        listed: dict[str, str] = {}
        # Model ids that an endpoint of this location or the model itself names as deployed.
        served: set[str] = set()
        models = self.items("models", "models")
        for item in models or ():
            model_id = _last(item.get("name"))
            if model_id is None:
                self.gap("models", ODD_NAME)
                continue
            display = item.get("displayName")
            if isinstance(display, str) and display:
                names[model_id] = display
            listed[model_id] = names.get(model_id, model_id)
            deployments = item.get("deployedModels")
            if isinstance(deployments, list) and deployments:
                served.add(model_id)
        engines = self.items("reasoningEngines", "reasoningEngines")
        for item in engines or ():
            self.engine(item)
        if engines is not None:
            self.gap("memoryBanks", BANKS_UNLISTED)
        endpoints = self.items("endpoints", "endpoints")
        for item in endpoints or ():
            served.update(self.endpoint(item, names))
        for model_id, name in listed.items():
            if model_id not in served:
                self.unserved.append((f"{self.project}/{self.location}/{model_id}", name))
        servers = self.items("mcpServers", "mcpServers", _REGISTRY_HOST)
        for item in servers or ():
            self.server(item)

    def items(self, kind: str, entries: str, host: str = "") -> list[dict[str, Any]] | None:
        """All items of a list call, or None after a gap that names the failed operation."""
        try:
            found, over = _pages(
                self.transport, host or self.host, f"{self.parent}/{kind}", entries, self.limit
            )
        except ApiError as error:
            self.gap(kind, _failed(f"{kind}.list", error))
            return None
        if over:
            self.gap(kind, OVER_LIMIT)
        self.readable += 1
        return found

    def engine(self, item: dict[str, Any]) -> None:
        engine_id = _last(item.get("name"))
        if engine_id is None:
            self.gap("reasoningEngines", ODD_NAME)
            return
        spec = _object(item.get("spec"))
        identity = spec.get("effectiveIdentity") or spec.get("serviceAccount")
        bank = _object(_object(item.get("contextSpec")).get("memoryBankConfig"))
        has_memory = "memoryBankConfig" in _object(item.get("contextSpec"))
        display = item.get("displayName")
        key = f"{self.project}/{self.location}/{engine_id}"
        name = display if isinstance(display, str) and display else engine_id
        if has_memory and not spec:
            self.banks.append(MemoryBank(key=key, name=name, retention_limited=_ttl_set(bank)))
            return
        self.engines.append(
            Engine(
                key=key,
                name=display if isinstance(display, str) and display else engine_id,
                identity=identity if isinstance(identity, str) else None,
                has_memory=has_memory,
                memory_retention_limited=_ttl_set(bank) if has_memory else None,
            )
        )

    def endpoint(self, item: dict[str, Any], names: dict[str, str]) -> set[str]:
        """Record the deployed models of an endpoint and return the ids of their models."""
        endpoint_id = _last(item.get("name"))
        if endpoint_id is None:
            self.gap("endpoints", ODD_NAME)
            return set()
        models: set[str] = set()
        entries = item.get("deployedModels", [])
        for entry in cast(list[Any], entries) if isinstance(entries, list) else []:
            deployed = _object(entry)
            deployed_id = deployed.get("id")
            if not isinstance(deployed_id, str) or not _ID.fullmatch(deployed_id):
                self.gap("endpoints", ODD_NAME)
                continue
            model_id = _last(deployed.get("model"))
            if model_id:
                models.add(model_id)
            label = deployed.get("displayName")
            name = names.get(model_id or "") or (label if isinstance(label, str) else None)
            account = deployed.get("serviceAccount")
            self.deployed.append(
                DeployedModel(
                    key=f"{self.project}/{self.location}/{endpoint_id}/{deployed_id}",
                    name=name or model_id or deployed_id,
                    service_account=account if isinstance(account, str) else None,
                )
            )
        return models

    def server(self, item: dict[str, Any]) -> None:
        server_id = _last(item.get("name"))
        if server_id is None:
            self.gap("mcpServers", ODD_NAME)
            return
        display = item.get("displayName")
        interfaces = item.get("interfaces")
        tools: list[RegistryTool] = []
        entries = item.get("tools", [])
        for entry in cast(list[Any], entries) if isinstance(entries, list) else []:
            tool = _object(entry)
            name = tool.get("name")
            if not isinstance(name, str) or not name.strip():
                self.gap("mcpServers", ODD_NAME)
                continue
            tools.append(RegistryTool(name=name, effect=_effect(tool.get("annotations"))))
        self.servers.append(
            RegistryServer(
                key=f"{self.project}/{self.location}/{server_id}",
                name=display if isinstance(display, str) and display else server_id,
                remote=isinstance(interfaces, list) and bool(cast(list[Any], interfaces)),
                tools=tuple(tools),
            )
        )


def _effect(annotations: object) -> ToolEffect | None:
    """The effect that MCP annotation hints claim, with the defaults of the MCP specification."""
    if not isinstance(annotations, dict):
        return None
    hints = cast(dict[str, Any], annotations)
    if hints.get("readOnlyHint") is True:
        return ToolEffect.READ
    if hints.get("destructiveHint") is False:
        return ToolEffect.WRITE
    return ToolEffect.IRREVERSIBLE


def _read_floor(transport: Transport, project: str) -> Floor:
    path = f"projects/{project}/locations/global/floorSetting"
    try:
        body = transport.get(_MODEL_ARMOR_HOST, path, {})
    except ApiError as error:
        return Floor(None, _failed("getFloorSetting", error))
    return _floor(_object(body))


def _floor(body: dict[str, Any]) -> Floor:
    """Decide from the four fields of the specification, section 10.

    The API omits fields that hold their default (false, an empty list, an unset enum), so a
    missing flag or list reads as false or empty; a value of another type is not understood.
    """
    enforced = body.get("enableFloorSettingEnforcement", False)
    services = body.get("integratedServices", [])
    platform = body.get("aiPlatformFloorSetting", {})
    filters = _object(_object(body.get("filterConfig")).get("piAndJailbreakFilterSettings"))
    injection = filters.get("filterEnforcement")
    if not isinstance(platform, dict):
        return Floor(None, FLOOR_ODD)
    block = cast(dict[str, Any], platform).get("inspectAndBlock", False)
    if not all(isinstance(flag, bool) for flag in (enforced, block)):
        return Floor(None, FLOOR_ODD)
    if not isinstance(services, list):
        return Floor(None, FLOOR_ODD)
    if not enforced or "AI_PLATFORM" not in cast(list[Any], services) or not block:
        return Floor(False)
    if injection == "DISABLED":
        return Floor(False)
    if injection == "ENABLED":
        return Floor(True)
    return Floor(None, FLOOR_FILTER_UNSET)


def _member(identity: str) -> str | None:
    """The IAM principal of an identity that an engine or a deployed model states."""
    if _EMAIL.fullmatch(identity):
        return f"serviceAccount:{identity}"
    if _PRINCIPAL.fullmatch(identity):
        return f"principal://{identity}"
    return None


@dataclass(frozen=True)
class _RoleAccess:
    endpoints: AccessLevel | None = None
    models: AccessLevel | None = None
    # Why the role's access is not fully known; empty when it is.
    reason: str = ""


def _higher(first: AccessLevel | None, second: AccessLevel | None) -> AccessLevel | None:
    if first is None or (second is not None and second.rank > first.rank):
        return second
    return first


def _role_access(permissions: Iterable[object]) -> _RoleAccess:
    endpoints: AccessLevel | None = None
    models: AccessLevel | None = None
    unclassified = False
    for permission in permissions:
        if not isinstance(permission, str):
            continue
        if permission == _PROJECT_ADMIN:
            endpoints = models = AccessLevel.ADMIN
            continue
        for prefix, is_endpoint in (("aiplatform.endpoints.", True), ("aiplatform.models.", False)):
            if not permission.startswith(prefix):
                continue
            verb = permission.removeprefix(prefix)
            if verb not in _VERBS:
                unclassified = True
            elif is_endpoint:
                endpoints = _higher(endpoints, _VERBS[verb])
            else:
                models = _higher(models, _VERBS[verb])
    return _RoleAccess(endpoints, models, UNCLASSIFIED if unclassified else "")


class _Policy:
    """Reads the allow policy of the project and the roles it grants to collected identities."""

    def __init__(self, transport: Transport, project: str, limit: int) -> None:
        self.transport = transport
        self.project = project
        self.limit = limit
        self.roles: dict[str, _RoleAccess] = {}

    def grants(self, identities: set[str]) -> dict[str, Grants]:
        try:
            assets, _ = _pages(
                self.transport,
                _ASSET_HOST,
                f"projects/{self.project}/assets",
                "assets",
                self.limit,
                {"contentType": "IAM_POLICY", "assetTypes": _PROJECT_ASSET},
            )
        except ApiError as error:
            reason = _failed("assets.list", error)
            return {identity: Grants(incomplete=frozenset({reason})) for identity in identities}
        project = next((item for item in assets if item.get("assetType") == _PROJECT_ASSET), None)
        if project is None:
            return {identity: Grants(incomplete=frozenset({NO_POLICY})) for identity in identities}
        shared: set[str] = set()
        ancestors = project.get("ancestors")
        if not isinstance(ancestors, list) or any(
            not isinstance(item, str) or not item.startswith("projects/")
            for item in cast(list[Any], ancestors)
        ):
            shared.add(INHERITED)
        endpoints: dict[str, AccessLevel | None] = dict.fromkeys(identities)
        models: dict[str, AccessLevel | None] = dict.fromkeys(identities)
        reasons: dict[str, set[str]] = {identity: set(shared) for identity in identities}
        bindings = _object(project.get("iamPolicy")).get("bindings", [])
        for entry in cast(list[Any], bindings) if isinstance(bindings, list) else []:
            binding = _object(entry)
            members = set(_strings(binding.get("members")))
            if any(
                member.startswith(("group:", "domain:", "principalSet://")) for member in members
            ):
                for identity in identities:
                    reasons[identity].add(MAY_INCLUDE)
            everyone = bool(members & {"allUsers", "allAuthenticatedUsers"})
            holders = [
                identity for identity in identities if everyone or _member(identity) in members
            ]
            if not holders:
                continue
            if binding.get("condition"):
                for identity in holders:
                    reasons[identity].add(CONDITIONAL)
                continue
            access = self.role(binding.get("role"))
            for identity in holders:
                endpoints[identity] = _higher(endpoints[identity], access.endpoints)
                models[identity] = _higher(models[identity], access.models)
                if access.reason:
                    reasons[identity].add(access.reason)
        return {
            identity: Grants(endpoints[identity], models[identity], frozenset(reasons[identity]))
            for identity in identities
        }

    def role(self, name: object) -> _RoleAccess:
        if not isinstance(name, str) or not _ROLE.fullmatch(name):
            return _RoleAccess(reason=ODD_ROLE)
        if name in self.roles:
            return self.roles[name]
        if len(self.roles) >= MAX_ROLES:
            return _RoleAccess(reason=ROLE_LIMIT)
        operation = {"roles": "roles.get", "projects": "projects.roles.get"}.get(
            name.split("/", 1)[0], "organizations.roles.get"
        )
        try:
            body = _object(self.transport.get(_IAM_HOST, name, {}))
        except ApiError as error:
            access = _RoleAccess(reason=_failed(operation, error))
        else:
            permissions = body.get("includedPermissions", [])
            access = _role_access(
                cast(list[Any], permissions) if isinstance(permissions, list) else []
            )
        self.roles[name] = access
        return access


def _strings(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    return [item for item in cast(list[Any], values) if isinstance(item, str)]


def _object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _last(name: object) -> str | None:
    """The last segment of a resource name, if it has the shape of an id."""
    if not isinstance(name, str):
        return None
    segment = name.rsplit("/", 1)[-1]
    return segment if _ID.fullmatch(segment) else None


def _ttl_set(bank: dict[str, Any]) -> bool:
    ttl = _object(bank.get("ttlConfig"))
    granular = _object(ttl.get("granularTtlConfig"))
    return bool(ttl.get("defaultTtl")) or any(granular.values())


def _slug(text: str) -> str:
    return _UNSAFE.sub("-", text).strip("-")[:100] or "unnamed"


def to_snapshot(estate: Estate, source: str, collected_at: datetime) -> Snapshot:
    nodes: dict[str, Node] = {}
    edges: dict[tuple[str, str, EdgeKind], Edge] = {}
    gaps: dict[str, CollectionGap] = {gap.scope: gap for gap in estate.gaps}
    provenance = Provenance.OBSERVED
    # The identity node of each identity value that an engine or a deployed model states.
    identity_nodes: dict[str, str] = {}

    def add(node: Node) -> str:
        nodes.setdefault(node.id, node)
        return node.id

    def link(
        source_id: str, target: str, kind: EdgeKind, access: AccessLevel | None = None
    ) -> None:
        edges.setdefault(
            (source_id, target, kind),
            Edge(source=source_id, target=target, kind=kind, provenance=provenance, access=access),
        )

    def gap(node_id: str, field: str, reason: str) -> None:
        scope = f"{node_id}.{field}"
        gaps.setdefault(scope, CollectionGap(scope=scope, reason=reason))

    def identity(value: str | None, owner: str, fallback: str) -> str | None:
        if value is None:
            gap(owner, "identity", NOT_STATED)
            return None
        if _EMAIL.fullmatch(value):
            node = add(Identity(id=f"identity/{_slug(value)}", name=value, provenance=provenance))
        elif _PRINCIPAL.fullmatch(value):
            node = add(
                Identity(
                    id=f"identity/{fallback}",
                    name=f"agent identity of {fallback}",
                    provenance=provenance,
                )
            )
        else:
            gap(owner, "identity", "the identity has a shape that is not understood")
            return None
        identity_nodes[value] = node
        return node

    floor = estate.floor or Floor(None, "the Model Armor floor setting was not read")
    application = add(
        AIApplication(
            id=f"app/{estate.project}", name=f"vertex-{estate.project}", provenance=provenance
        )
    )
    for engine in estate.engines:
        agent = add(Agent(id=f"agent/{engine.key}", name=engine.name, provenance=provenance))
        link(application, agent, EdgeKind.CONTAINS)
        for field_name in ("users", "inputs"):
            gap(agent, field_name, NOT_STATED)
        for field_name in ("tools", "knowledge", "guardrail", "delegates_to", "models"):
            gap(agent, field_name, CODE_NOT_READ)
        model = add(
            ModelDeployment(
                id=f"model/{engine.key}", name=f"{engine.name} model", provenance=provenance
            )
        )
        link(agent, model, EdgeKind.USES_MODEL)
        if floor.blocks is True:
            gap(model, "prompt_attack_filter", FLOOR_BLOCKS_ENGINE)
        elif floor.blocks is False:
            gap(model, "prompt_attack_filter", FLOOR_OFF_ENGINE)
        else:
            gap(model, "prompt_attack_filter", floor.reason)
        if identity_id := identity(engine.identity, agent, _slug(engine.key)):
            link(agent, identity_id, EdgeKind.RUNS_AS)
        if engine.has_memory:
            memory = add(
                AgentMemory(
                    id=f"memory/{engine.key}",
                    name=f"{engine.name} memory bank",
                    provenance=provenance,
                    retention_limited=engine.memory_retention_limited,
                )
            )
            link(agent, memory, EdgeKind.READS_MEMORY)
            link(agent, memory, EdgeKind.WRITES_MEMORY)
            gap(agent, "reads_memory", MEMORY_USE)
            gap(agent, "writes_memory", MEMORY_USE)
    for bank in estate.banks:
        add(
            AgentMemory(
                id=f"memory/{bank.key}",
                name=f"{bank.name} memory bank",
                provenance=provenance,
                retention_limited=bank.retention_limited,
            )
        )
    if floor.blocks is None and not estate.engines and not estate.deployed_models:
        gap(application, "prompt_attack_filter", floor.reason)
    endpoint_models: list[str] = []
    for deployed in estate.deployed_models:
        model_id = add(
            ModelDeployment(
                id=f"model/{deployed.key}",
                name=deployed.name,
                provenance=provenance,
                key_access_enabled=False,
                # Model Armor screens only Gemini calls, so a floor setting that blocks still
                # leaves a deployment unknown, while one that does not block leaves no filter.
                prompt_attack_filter=False if floor.blocks is False else None,
            )
        )
        endpoint_models.append(model_id)
        if floor.blocks is True:
            gap(model_id, "prompt_attack_filter", FLOOR_BLOCKS_GEMINI_ONLY)
        elif floor.blocks is None:
            gap(model_id, "prompt_attack_filter", floor.reason)
        if deployed.service_account is not None:
            identity(deployed.service_account, model_id, _slug(deployed.key))
    unserved_models: list[str] = []
    for key, name in estate.unserved_models:
        unserved_models.append(
            add(
                ModelDeployment(
                    id=f"model/{key}", name=name, provenance=provenance, key_access_enabled=False
                )
            )
        )
    for server in estate.servers:
        server_id = add(
            McpServer(
                id=f"mcp/{server.key}",
                name=server.name,
                provenance=Provenance.DECLARED,
                transport=McpTransport.REMOTE if server.remote else None,
            )
        )
        if not server.tools:
            gap(server_id, "provides", NO_TOOLS)
        else:
            gap(server_id, TOOL_EFFECTS_FIELD, TOOL_NOT_READ)
        taken: set[str] = set()
        for tool in server.tools:
            tool_id = _unique(f"tool/{server.key}/{_slug(tool.name)}", taken)
            add(
                Tool(id=tool_id, name=tool.name, provenance=Provenance.DECLARED, effect=tool.effect)
            )
            edges.setdefault(
                (server_id, tool_id, EdgeKind.PROVIDES),
                Edge(
                    source=server_id,
                    target=tool_id,
                    kind=EdgeKind.PROVIDES,
                    provenance=Provenance.DECLARED,
                ),
            )
    for value, grants in (estate.grants or {}).items():
        holder = identity_nodes.get(value)
        if holder is None:
            continue
        for targets, level in (
            (endpoint_models, grants.endpoints),
            (unserved_models, grants.models),
        ):
            for target in targets if level is not None else ():
                link(holder, target, EdgeKind.HAS_ROLE_ON, level)
        # An endpoint can have an allow policy of its own, which can add access to its models.
        reasons = grants.incomplete | ({ENDPOINT_POLICIES} if endpoint_models else set[str]())
        if reasons:
            gap(holder, "roles", "; ".join(sorted(reasons)))
    try:
        return Snapshot(
            schema_version="0.8",
            collected_at=collected_at,
            source=source,
            nodes=tuple(sorted(nodes.values(), key=lambda node: node.id)),
            edges=tuple(edges[key] for key in sorted(edges)),
            gaps=tuple(gaps[scope] for scope in sorted(gaps)),
        )
    except ValidationError as error:
        raise CollectionError(describe_errors(error, "snapshot")) from error


def _unique(candidate: str, taken: set[str]) -> str:
    """The id, or the id with -2, -3 when an earlier tool of the server already has it."""
    result, number = candidate, 2
    while result in taken:
        result, number = f"{candidate}-{number}", number + 1
    taken.add(result)
    return result
