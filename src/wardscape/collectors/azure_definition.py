"""Read the tools, MCP servers, knowledge and memory that a Foundry prompt agent definition names.

Only the `type` of each tool and the names below are read. Server URLs, headers, OAuth tokens,
connections, OpenAPI documents, function schemas, descriptions and instructions are never copied.
Sections 9 to 11 of docs/specs/azure-foundry-collector.md describe the mapping.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from wardscape.model.nodes import Approval, MemoryScope, ToolEffect, ToolOrigin

# The fields of an agent that a prompt definition states completely, as the manifest names them.
FIELDS = ("tools", "knowledge", "delegates_to", "reads_memory", "writes_memory")

HOSTED = "the code of a hosted agent chooses it, and the code is not read"
WORKFLOW = "the workflow of the agent chooses it, and the workflow is not read"
OTHER_KIND = "the definition of this kind of agent is not mapped"
UNREADABLE = "the definition of the agent could not be read"
SKILLS = "the skills of the agent add tools that are not listed"
HARNESS = "the harness of the agent adds tools that are not listed"
SERVER_TOOLS = "an MCP server of the agent lists no tools, and a running server is not asked"
A2A = "the agent calls an agent over A2A, which is outside the snapshot"
ODD_NAME = "a tool name of an unexpected shape was skipped"
TWICE = "two tools of the agent have the same name; the second was skipped"
NAMELESS_INDEX = "a search index without a name is not mapped"
ODD_TYPE = "a tool of a type with an unexpected shape is not mapped"
APPLICATION_RUNS_CALLS = "the application runs the calls"
FUNCTION_APP = "the function runs as the identity of its function app, which is not read"
SERVER_RUNS_CALLS = "the MCP server runs the calls with credentials that are not read"
API_ORIGIN = "who runs the API of the tool is not stated"
SERVER_ORIGIN = "who runs the MCP server is not stated"

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_TYPE = re.compile(r"[a-z][a-z0-9_]{0,63}")
USER_SCOPE = "{{$userId}}"

_WEB = frozenset(
    {"bing_grounding", "bing_custom_search_preview", "web_search", "web_search_preview"}
)
_KNOWLEDGE_NOT_MAPPED = frozenset(
    {
        "sharepoint_grounding_preview",
        "fabric_dataagent_preview",
        "fabric_iq_preview",
        "work_iq_preview",
    }
)


@dataclass(frozen=True)
class ToolRecord:
    slot: str
    name: str
    origin: ToolOrigin | None = None
    effect: ToolEffect | None = None
    caller_authentication: bool | None = None
    approval: Approval | None = None
    server: str | None = None
    # Gaps of the tool beyond reads, writes, sends_to and an unknown effect: (field, reason).
    gaps: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class KnowledgeRecord:
    slot: str
    name: str


@dataclass(frozen=True)
class MemoryRecord:
    store: str
    # None when the scope is a template that is not understood.
    scope: MemoryScope | None


@dataclass
class Definition:
    kind: str | None = None
    # The content filter policy that the definition applies to the agent's runs.
    rai_policy: str | None = None
    tools: list[ToolRecord] = field(default_factory=lambda: [])
    # Labels of MCP servers, with whether the definition lists their tools.
    servers: dict[str, bool] = field(default_factory=lambda: {})
    knowledge: list[KnowledgeRecord] = field(default_factory=lambda: [])
    memories: list[MemoryRecord] = field(default_factory=lambda: [])
    web: bool = False
    # Reasons per agent field that the definition does not state completely.
    gaps: dict[str, set[str]] = field(default_factory=lambda: {})

    def gap(self, name: str, reason: str) -> None:
        self.gaps.setdefault(name, set()).add(reason)


def read_definition(definition: object, limit: int) -> Definition:
    """What the latest definition of an agent states. Every field it cannot state is a gap."""
    if not isinstance(definition, dict):
        result = Definition()
        for name in FIELDS:
            result.gap(name, UNREADABLE)
        return result
    body = cast(dict[str, Any], definition)
    kind = body.get("kind")
    rai = _object(body.get("rai_config")).get("rai_policy_name")
    result = Definition(
        kind=kind if isinstance(kind, str) else None,
        rai_policy=rai if isinstance(rai, str) and rai else None,
    )
    if kind != "prompt":
        reason = {"hosted": HOSTED, "workflow": WORKFLOW}.get(str(kind), OTHER_KIND)
        for name in FIELDS:
            result.gap(name, reason)
        return result
    tools = body.get("tools", [])
    if not isinstance(tools, list):
        for name in FIELDS:
            result.gap(name, UNREADABLE)
        return result
    if body.get("skills"):
        result.gap("tools", SKILLS)
    if body.get("harness") is not None:
        result.gap("tools", HARNESS)
    _Reader(result, limit).read(cast(list[Any], tools))
    return result


class _Reader:
    def __init__(self, result: Definition, limit: int) -> None:
        self.result = result
        self.limit = limit
        self.slots: set[str] = set()
        self.unmapped: set[str] = set()
        self.unmapped_knowledge: set[str] = set()

    def read(self, entries: list[Any]) -> None:
        for entry in entries:
            if not isinstance(entry, dict):
                self.result.gap("tools", ODD_TYPE)
                continue
            self.entry(cast(dict[str, Any], entry))
        if len(self.result.tools) > self.limit:
            del self.result.tools[self.limit :]
            self.result.gap("tools", f"more than {self.limit} tools; the rest was not collected")
        if self.unmapped:
            self.result.gap(
                "tools", f"tools of type {', '.join(sorted(self.unmapped))} are not mapped"
            )
        if self.unmapped_knowledge:
            types = ", ".join(sorted(self.unmapped_knowledge))
            self.result.gap("knowledge", f"knowledge of type {types} is not mapped")

    def entry(self, entry: dict[str, Any]) -> None:
        kind = entry.get("type")
        if not isinstance(kind, str) or not _TYPE.fullmatch(kind):
            self.result.gap("tools", ODD_TYPE)
            return
        if kind in ("function", "custom"):
            self.tool(
                entry.get("name"),
                origin=ToolOrigin.APPLICATION,
                gaps=(("identity", APPLICATION_RUNS_CALLS),),
            )
        elif kind == "openapi":
            spec = _object(entry.get("openapi"))
            anonymous = _object(spec.get("auth")).get("type") == "anonymous"
            self.tool(
                spec.get("name"),
                caller_authentication=False if anonymous else None,
                gaps=(("origin", API_ORIGIN),),
            )
        elif kind == "azure_function":
            function = _object(_object(entry.get("azure_function")).get("function"))
            self.tool(
                function.get("name"),
                origin=ToolOrigin.APPLICATION,
                gaps=(("identity", FUNCTION_APP),),
            )
        elif kind == "code_interpreter":
            self.add(
                ToolRecord(
                    slot="code_interpreter",
                    name="code interpreter",
                    origin=ToolOrigin.PLATFORM,
                    effect=ToolEffect.CODE_EXECUTION,
                )
            )
        elif kind == "mcp":
            self.server(entry)
        elif kind == "file_search":
            self.vector_stores(entry.get("vector_store_ids"))
        elif kind == "azure_ai_search":
            self.indexes(_object(entry.get("azure_ai_search")).get("indexes"))
        elif kind in _WEB:
            self.result.web = True
        elif kind == "memory_search_preview":
            self.memory(entry)
        elif kind in ("a2a", "a2a_preview"):
            self.result.gap("delegates_to", A2A)
        elif kind in _KNOWLEDGE_NOT_MAPPED:
            self.unmapped_knowledge.add(kind)
        else:
            self.unmapped.add(kind)

    def add(self, record: ToolRecord) -> None:
        if record.slot in self.slots:
            self.result.gap("tools", TWICE)
            return
        self.slots.add(record.slot)
        self.result.tools.append(record)

    def tool(
        self,
        name: object,
        origin: ToolOrigin | None = None,
        caller_authentication: bool | None = None,
        gaps: tuple[tuple[str, str], ...] = (),
    ) -> None:
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            self.result.gap("tools", ODD_NAME)
            return
        self.add(
            ToolRecord(
                slot=name,
                name=name,
                origin=origin,
                caller_authentication=caller_authentication,
                gaps=gaps,
            )
        )

    def server(self, entry: dict[str, Any]) -> None:
        label = entry.get("server_label")
        if not isinstance(label, str) or not _NAME.fullmatch(label):
            self.result.gap("tools", ODD_NAME)
            return
        names = _tool_names(entry.get("allowed_tools"))
        if label in self.result.servers:
            self.result.gap("tools", TWICE)
            return
        self.result.servers[label] = bool(names)
        if not names:
            self.result.gap("tools", SERVER_TOOLS)
            return
        for name in names:
            if not _NAME.fullmatch(name):
                self.result.gap("tools", ODD_NAME)
                continue
            self.add(
                ToolRecord(
                    slot=f"{label}/{name}",
                    name=name,
                    approval=approval_of(entry.get("require_approval"), name),
                    server=label,
                    gaps=(("origin", SERVER_ORIGIN), ("identity", SERVER_RUNS_CALLS)),
                )
            )

    def vector_stores(self, ids: object) -> None:
        if not isinstance(ids, list):
            self.result.gap("knowledge", UNREADABLE)
            return
        for item in cast(list[Any], ids):
            if isinstance(item, str) and _NAME.fullmatch(item):
                self.result.knowledge.append(KnowledgeRecord(slot=item, name=item))
            else:
                self.result.gap("knowledge", ODD_NAME)

    def indexes(self, indexes: object) -> None:
        if not isinstance(indexes, list):
            self.result.gap("knowledge", UNREADABLE)
            return
        for item in cast(list[Any], indexes):
            index = _object(item)
            name = index.get("index_name")
            if not isinstance(name, str):
                self.result.gap("knowledge", NAMELESS_INDEX)
                continue
            connection = index.get("project_connection_id")
            # A connection id is a resource id or a bare name; its last segment names it.
            last = connection.rstrip("/").rsplit("/", 1)[-1] if isinstance(connection, str) else ""
            if not _NAME.fullmatch(name) or (last and not _NAME.fullmatch(last)):
                self.result.gap("knowledge", ODD_NAME)
                continue
            slot = f"{last}/{name}" if last else name
            self.result.knowledge.append(KnowledgeRecord(slot=slot, name=name))

    def memory(self, entry: dict[str, Any]) -> None:
        store = entry.get("memory_store_name")
        if not isinstance(store, str) or not _NAME.fullmatch(store):
            self.result.gap("reads_memory", ODD_NAME)
            self.result.gap("writes_memory", ODD_NAME)
            return
        self.result.memories.append(MemoryRecord(store=store, scope=_scope(entry.get("scope"))))


def _scope(value: object) -> MemoryScope | None:
    if value == USER_SCOPE:
        return MemoryScope.USER
    # A fixed namespace is shared by every caller of every agent that names it.
    if isinstance(value, str) and value and "{{" not in value:
        return MemoryScope.SHARED
    return None


def _tool_names(allowed: object) -> list[str]:
    """The tool names that `allowed_tools` lists, as a list or as `tool_names` of a filter."""
    if isinstance(allowed, dict):
        allowed = cast(dict[str, Any], allowed).get("tool_names")
    if not isinstance(allowed, list):
        return []
    names: list[str] = []
    for item in cast(list[Any], allowed):
        if isinstance(item, str) and item not in names:
            names.append(item)
    return names


def approval_of(setting: object, name: str) -> Approval | None:
    """Who approves a call of one tool of an MCP server, from `require_approval`.

    No value means `always`, the default that the Foundry reference states. The service then stops
    before each call until the application approves it, as a Bedrock user confirmation does.
    """
    if setting is None or setting == "always":
        return Approval.HUMAN
    if setting == "never":
        return Approval.NONE
    if not isinstance(setting, dict):
        return None
    parts = cast(dict[str, Any], setting)
    filters = [_object(parts.get("always")), _object(parts.get("never"))]
    if name in _names(filters[0]):
        return Approval.HUMAN
    if name in _names(filters[1]):
        return Approval.NONE
    # Which tools a server marks read-only is not known, so a read_only filter leaves it open.
    if any("read_only" in item for item in filters):
        return None
    return Approval.HUMAN


def _names(item: dict[str, Any]) -> Sequence[str]:
    names = item.get("tool_names")
    if not isinstance(names, list):
        return ()
    return [name for name in cast(list[Any], names) if isinstance(name, str)]


def _object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}
