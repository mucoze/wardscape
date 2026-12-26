"""Read MCP configuration files and agent framework source from local paths.

Nothing is imported or run, and no value other than a name is kept from a file. The specifications
are docs/specs/mcp-framework-collector.md and docs/specs/agent-framework-readers.md.
"""

import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from wardscape.collectors import safe_json
from wardscape.collectors.agent_code import (
    AgentFact,
    Exported,
    Facts,
    KnowledgeFact,
    ServerFact,
    ToolFact,
    read_source,
)
from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.collectors.mcp_config import CONFIG_NAMES, Server, read_servers
from wardscape.collectors.mcp_tools import ListedTool, read_tools
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    AIApplication,
    KnowledgeSource,
    McpServer,
    McpTransport,
    Node,
    Provenance,
    Tool,
    ToolOrigin,
)
from wardscape.model.snapshot import TOOL_EFFECTS_FIELD, CollectionGap, Snapshot

MAX_FILES = 2000
MAX_JSON_BYTES = 5 * 1024 * 1024
MAX_PYTHON_BYTES = 1024 * 1024
# Files read at once while one file's imports are followed.
MAX_IMPORT_DEPTH = 32
_SKIPPED_DIRECTORIES = frozenset(
    {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox"}
)
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]+")

SERVER_TOOLS = "the tools of an MCP server are not read from its configuration"
NOT_IN_FILES = "not stated in the files that were read"
REMOTE_TOOLS = (
    "the tools of a remote server can depend on the credentials used to read them, "
    "so the saved list may not be what an agent sees"
)
NO_SERVER_OF_NAME = "no server of this name"
TOOL_EFFECTS_OF_SERVER = "what the listed tools read, write and send is not listed"
SERVER_TOOLS_OF_AGENT = "the agent uses an MCP server or a tool list that is not understood"
KNOWLEDGE_OF_AGENT = "the agent uses a query engine or retriever whose index is not understood"
KNOWLEDGE_CONTENT = "the documents that the index holds are not read"
DELEGATION = "delegation is set in a way that is not understood"
MEMORY = "memory of this agent is not read"
TOOL_EFFECTS = "what the tool reads, writes and sends is not read from source"
DISAGREE = "the files state different values"
MISSING = "could not be read"
TOO_MANY = f"more than {MAX_FILES} files; the rest are not read"
UNREAD = "which wardscape does not read, so its agents, tools and memory are not collected"
NO_SERVERS = "no mcpServers or servers entry"
SCOPE = (
    "the session id or the store is chosen at run time or outside the file, which decides whose "
    "runs share the session"
)


def slug(text: str) -> str:
    return _UNSAFE.sub("-", text).strip("-")[:80] or "unnamed"


class ProjectCollector:
    def __init__(
        self,
        paths: list[Path],
        collected_at: datetime | None = None,
        mcp_tools: Path | None = None,
    ) -> None:
        if not paths:
            raise CollectionError("give at least one file or directory")
        if mcp_tools is not None and not mcp_tools.is_dir():
            raise CollectionError(f"cannot read {mcp_tools}: not a directory")
        self._paths = paths
        self._mcp_tools = mcp_tools
        self._collected_at = collected_at

    def collect(self) -> Snapshot:
        first = self._paths[0]
        name = (first.resolve().stem if first.is_file() else first.resolve().name) or "project"
        build = _Build(slug(name), name, self._mcp_tools)
        files = list(_discover(self._paths, build))
        build.index(files)
        for relative, path in files:
            build.read(relative, path)
        build.finish()
        try:
            return Snapshot(
                schema_version="0.8",
                collected_at=self._collected_at or datetime.now(UTC),
                source=f"project:{build.scope}",
                nodes=tuple(sorted(build.nodes.values(), key=lambda node: node.id)),
                edges=tuple(build.edges[key] for key in sorted(build.edges)),
                gaps=tuple(build.gaps[scope] for scope in sorted(build.gaps)),
            )
        except ValidationError as error:
            raise CollectionError(describe_errors(error, "snapshot")) from error


def _discover(paths: list[Path], build: "_Build") -> Iterator[tuple[str, Path]]:
    """Yield the files to read in a fixed order. Symbolic links are not followed."""
    found: dict[Path, str] = {}
    for path in paths:
        if path.is_file():
            if path.suffix.lower() not in {".json", ".py"}:
                raise CollectionError(f"{path.name}: not an MCP configuration or a Python file")
            found.setdefault(path.resolve(), path.name)
        elif path.is_dir():
            for directory, names, files in os.walk(path):
                names[:] = sorted(item for item in names if item not in _SKIPPED_DIRECTORIES)
                for file in sorted(files):
                    full = Path(directory, file)
                    if full.is_symlink() or not _wanted(file):
                        continue
                    found.setdefault(full.resolve(), full.relative_to(path).as_posix())
        else:
            raise CollectionError(f"cannot read {path}: no such file or directory")
    for index, (full, relative) in enumerate(sorted(found.items(), key=lambda item: item[1])):
        if index == MAX_FILES:
            build.gap(f"app/{build.scope}", "files", TOO_MANY)
            return
        yield relative, full


def _wanted(file: str) -> bool:
    return file in CONFIG_NAMES or file.endswith(".py")


class _Build:
    def __init__(self, scope: str, name: str, mcp_tools: Path | None = None) -> None:
        self.scope = scope
        self.mcp_tools = mcp_tools
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, EdgeKind], Edge] = {}
        self.gaps: dict[str, CollectionGap] = {}
        self.app = f"app/{scope}"
        self.nodes[self.app] = AIApplication(id=self.app, name=name, provenance=Provenance.DECLARED)
        self.facts: list[Facts] = []
        self.servers: dict[str, McpServer] = {}
        # Servers by node id whose saved list was read, with their tools in list order.
        self.listed: dict[str, list[ListedTool]] = {}
        self.tool_nodes: dict[str, list[str]] = {}
        # Servers whose tools the source states, such as in-process servers, with those tool nodes.
        self.provided: dict[str, list[str]] = {}
        # The node of each knowledge source that the readers state, by the id of its fact.
        self.index_ids: dict[int, str] = {}
        # Python files are keyed by their resolved path: two given directories can each hold a file
        # with the same relative name, and each is read.
        self.sources: dict[str, Path] = {}
        self.labels: dict[str, str] = {}
        # Dotted module paths of the Python files of the run, None where two files have one.
        self.modules: dict[str, str | None] = {}
        self.parsed: dict[str, tuple[Facts | None, str | None]] = {}
        self.reading: set[str] = set()

    def index(self, files: list[tuple[str, Path]]) -> None:
        """Map the dotted path of each Python file to it. Only files already found are listed, so
        a path outside the given directories or behind a link is never resolved."""
        for relative, path in files:
            if path.suffix.lower() != ".py":
                continue
            key = str(path)
            self.sources[key] = path
            self.labels[key] = relative
            parts = _dotted(relative)
            if parts is not None:
                name = ".".join(parts)
                self.modules[name] = None if name in self.modules else key

    def resolve(self, importer: str, module: str, level: int, name: str) -> Exported | None:
        """What a module-level name of another file of the run is bound to."""
        parts = module.split(".") if module else []
        if level:
            label = self.labels[importer]
            here = _dotted(label)
            if here is None:
                return None
            package = here[:-1] if not label.endswith("__init__.py") else here
            if level - 1 > len(package):
                return None
            parts = package[: len(package) - (level - 1)] + parts
        if not parts or not all(part.isidentifier() for part in parts):
            return None
        target = self.modules.get(".".join(parts))
        if target is None or target == importer:
            return None
        if len(self.reading) >= MAX_IMPORT_DEPTH:
            # A chain of files that import each other would otherwise recurse without a limit.
            return None
        facts, _ = self.python(target)
        return facts.exports.get(name) if facts is not None else None

    def python(self, key: str) -> tuple[Facts | None, str | None]:
        """The facts of a file, or the reason it is not read. A file is read once."""
        if key in self.parsed:
            return self.parsed[key]
        if key in self.reading:
            # Files that import each other: the second to be read sees no names of the first.
            return None, None
        self.reading.add(key)
        try:
            result = self._parse(key)
        finally:
            self.reading.discard(key)
        self.parsed[key] = result
        return result

    def _parse(self, key: str) -> tuple[Facts | None, str | None]:
        path = self.sources[key]
        relative = self.labels[key]
        try:
            if path.stat().st_size > MAX_PYTHON_BYTES:
                return None, f"{relative}: too large to read"
            content = path.read_bytes()
        except OSError:
            return None, f"{relative}: {MISSING}"
        try:
            facts = read_source(
                content,
                key,
                lambda module, level, name: self.resolve(key, module, level, name),
            )
        except CollectionError as error:
            return None, f"{relative}: {error}"
        return facts, None

    def gap(self, node_id: str, field: str, reason: str) -> None:
        scope = f"{node_id}.{field}"
        known = self.gaps.get(scope)
        if known is None:
            self.gaps[scope] = CollectionGap(scope=scope, reason=reason)
        elif reason not in known.reason:
            # Several files can fail under one scope; each one is named.
            self.gaps[scope] = CollectionGap(scope=scope, reason=f"{known.reason}; {reason}")

    def link(self, source: str, target: str, kind: EdgeKind) -> None:
        self.edges.setdefault(
            (source, target, kind),
            Edge(source=source, target=target, kind=kind, provenance=Provenance.DECLARED),
        )

    def read(self, relative: str, path: Path) -> None:
        # The path names the file in a gap; it is shown as a name and never read as data.
        label = f"app/{self.scope}"
        if path.suffix.lower() != ".json":
            facts, problem = self.python(str(path))
            if problem is not None:
                self.gap(label, "files", problem)
            if facts is not None:
                self.facts.append(facts)
                for framework in facts.unread:
                    self.gap(label, "frameworks", f"{relative}: imports {framework}, {UNREAD}")
                for note in facts.notes:
                    self.gap(label, "frameworks", f"{relative}: {note}, {UNREAD}")
            return
        try:
            if path.stat().st_size > MAX_JSON_BYTES:
                self.gap(label, "files", f"{relative}: too large to read")
                return
            content = path.read_bytes()
        except OSError:
            self.gap(label, "files", f"{relative}: {MISSING}")
            return
        try:
            servers = read_servers(safe_json.load(content))
            if servers is None:
                self.gap(label, "files", f"{relative}: {NO_SERVERS}")
            for server in servers or []:
                self.add_server(server.name, server)
        except CollectionError as error:
            self.gap(label, "files", f"{relative}: {error}")

    def add_server(self, name: str, server: Server | ServerFact) -> str:
        node_id = f"mcp/{self.scope}/{slug(name)}"
        new = McpServer(
            id=node_id,
            name=name,
            provenance=Provenance.DECLARED,
            transport=server.transport,
            version_pinned=server.version_pinned,
            origin=server.origin if isinstance(server, ServerFact) else None,
        )
        known = self.servers.get(node_id)
        if known is None:
            self.servers[node_id] = new
            self.nodes[node_id] = new
            return node_id
        values = known.model_dump()
        for attribute in ("transport", "version_pinned", "origin"):
            if values[attribute] != getattr(new, attribute):
                values[attribute] = None
                self.gap(node_id, attribute, DISAGREE)
        merged = McpServer.model_validate(values)
        self.servers[node_id] = merged
        self.nodes[node_id] = merged
        return node_id

    def finish(self) -> None:
        taken: set[str] = set()
        tool_ids: dict[str, str] = {}
        agent_ids: dict[int, str] = {}
        server_ids: dict[int, str] = {}

        def unique(prefix: str, name: str) -> str:
            base = f"{prefix}/{self.scope}/{slug(name)}"
            candidate, number = base, 1
            while candidate in taken:
                number += 1
                candidate = f"{base}-{number}"
            taken.add(candidate)
            return candidate

        for facts in self.facts:
            for server in facts.servers:
                server_ids[id(server)] = self.add_server(server.name, server)
            for agent in facts.agents:
                agent_id = unique("agent", agent.name)
                agent_ids[id(agent)] = agent_id
                self.nodes[agent_id] = Agent(
                    id=agent_id, name=agent.name, provenance=Provenance.DECLARED
                )
                self.link(self.app, agent_id, EdgeKind.CONTAINS)
        for facts in self.facts:
            for server in facts.servers:
                if server.provides is not None:
                    self.provide(server_ids[id(server)], server, tool_ids)
        self.read_tool_lists()
        for facts in self.facts:
            for agent in facts.agents:
                self.agent(agent, agent_ids, tool_ids, server_ids)
            for memory in facts.memories:
                memory_id = unique("memory", memory.name)
                self.nodes[memory_id] = AgentMemory(
                    id=memory_id,
                    name=memory.name,
                    provenance=Provenance.DECLARED,
                    scope=memory.scope,
                    retention_limited=memory.retention_limited,
                )
                if memory.scope is None:
                    self.gap(memory_id, "scope", memory.scope_gap or SCOPE)
                writers = memory.agents if memory.writers is None else memory.writers
                for member in memory.agents:
                    self.link(agent_ids[id(member)], memory_id, EdgeKind.READS_MEMORY)
                for member in writers:
                    self.link(agent_ids[id(member)], memory_id, EdgeKind.WRITES_MEMORY)

    def provide(self, node_id: str, server: ServerFact, tool_ids: dict[str, str]) -> None:
        """Add the tools that the source gives a server, which a saved list does not replace."""
        ids = self.provided.setdefault(node_id, [])
        for tool in server.provides or []:
            tool_id = self.tool(tool, tool_ids)
            self.link(node_id, tool_id, EdgeKind.PROVIDES)
            if tool_id not in ids:
                ids.append(tool_id)

    def read_tool_lists(self) -> None:
        """Add the tools of each server that has a saved list, and the gaps of those that do not."""
        label = f"app/{self.scope}"
        by_name = {server.name: node_id for node_id, server in self.servers.items()}
        if self.mcp_tools is not None:
            try:
                names = sorted(item.name for item in self.mcp_tools.iterdir())
            except OSError:
                self.gap(label, "files", f"the tool list directory: {MISSING}")
                names = []
            for file in names:
                path = self.mcp_tools / file
                if path.suffix.lower() != ".json" or path.is_symlink() or not path.is_file():
                    continue
                node_id = by_name.get(path.stem)
                if node_id in self.provided:
                    continue
                if node_id is None:
                    self.gap(label, "files", f"{file}: {NO_SERVER_OF_NAME}")
                else:
                    self.read_tool_list(file, path, node_id)
        for node_id, server in self.servers.items():
            if node_id in self.provided:
                continue
            if node_id not in self.listed:
                self.gap(node_id, "provides", SERVER_TOOLS)
                continue
            if self.listed[node_id]:
                self.gap(node_id, TOOL_EFFECTS_FIELD, TOOL_EFFECTS_OF_SERVER)
            if server.transport is not McpTransport.LOCAL_PROCESS:
                # An unknown transport may be a remote one, whose list can depend on the caller.
                self.gap(node_id, "provides", REMOTE_TOOLS)

    def read_tool_list(self, file: str, path: Path, node_id: str) -> None:
        label = f"app/{self.scope}"
        try:
            if path.stat().st_size > MAX_JSON_BYTES:
                self.gap(label, "files", f"{file}: too large to read")
                return
            content = path.read_bytes()
        except OSError:
            self.gap(label, "files", f"{file}: {MISSING}")
            return
        try:
            tools = read_tools(content)
        except CollectionError as error:
            self.gap(label, "files", f"{file}: {error}")
            return
        self.listed[node_id] = tools
        taken: set[str] = set()
        ids: list[str] = []
        prefix = f"tool/{self.scope}/{node_id.rsplit('/', 1)[1]}"
        for tool in tools:
            base = f"{prefix}/{slug(tool.name)}"
            tool_id, number = base, 1
            while tool_id in taken or tool_id in self.nodes:
                number += 1
                tool_id = f"{base}-{number}"
            taken.add(tool_id)
            ids.append(tool_id)
            self.nodes[tool_id] = Tool(
                id=tool_id, name=tool.name, provenance=Provenance.DECLARED, effect=tool.effect
            )
            self.link(node_id, tool_id, EdgeKind.PROVIDES)
        self.tool_nodes[node_id] = ids

    def agent(
        self,
        agent: AgentFact,
        agent_ids: dict[int, str],
        tool_ids: dict[str, str],
        server_ids: dict[int, str],
    ) -> None:
        agent_id = agent_ids[id(agent)]
        cleared = not agent.unclear_run and not any(
            agent.framework in f.unknown_runs for f in self.facts
        )
        for field in ("users", "inputs", "identity", "models"):
            self.gap(agent_id, field, NOT_IN_FILES)
        if not agent.knowledge_known:
            self.gap(agent_id, "knowledge", NOT_IN_FILES)
        elif "knowledge" in agent.gaps or "tools" in agent.gaps:
            self.gap(agent_id, "knowledge", KNOWLEDGE_OF_AGENT)
        for source in agent.knowledge:
            self.link(agent_id, self.source(source), EdgeKind.RETRIEVES_FROM)
        for tool in agent.tools:
            self.link(agent_id, self.tool(tool, tool_ids), EdgeKind.CAN_INVOKE)
        for target in agent.delegates:
            self.link(agent_id, agent_ids[id(target)], EdgeKind.DELEGATES_TO)
        unlisted = False
        used = [(server_ids[id(server)], server.filtered) for server in agent.servers]
        by_name = {server.name: node_id for node_id, server in self.servers.items()}
        for name in sorted(agent.server_names):
            if name in by_name:
                used.append((by_name[name], False))
            else:
                unlisted = True
        for node_id, filtered in used:
            if node_id in self.provided:
                for tool_id in self.provided[node_id]:
                    self.link(agent_id, tool_id, EdgeKind.CAN_INVOKE)
                continue
            if node_id not in self.listed or filtered:
                unlisted = True
            for tool_id in self.tool_nodes.get(node_id, []):
                self.link(agent_id, tool_id, EdgeKind.CAN_INVOKE)
        if "tools" in agent.gaps or unlisted:
            self.gap(agent_id, "tools", SERVER_TOOLS_OF_AGENT)
        if "delegates_to" in agent.gaps:
            self.gap(agent_id, "delegates_to", DELEGATION)
        known = (agent.memory_known or agent.session_linked) and cleared
        if not known or agent.reads_unread:
            self.gap(agent_id, "reads_memory", MEMORY)
        if not known or agent.writes_unread:
            self.gap(agent_id, "writes_memory", MEMORY)

    def source(self, source: KnowledgeFact) -> str:
        known = self.index_ids.get(id(source))
        if known is not None:
            return known
        base = f"index/{self.scope}/{slug(source.name)}"
        node_id, number = base, 1
        while node_id in self.nodes:
            number += 1
            node_id = f"{base}-{number}"
        self.index_ids[id(source)] = node_id
        self.nodes[node_id] = KnowledgeSource(
            id=node_id, name=source.name, provenance=Provenance.DECLARED
        )
        self.gap(node_id, "content", KNOWLEDGE_CONTENT)
        return node_id

    def tool(self, tool: ToolFact, tool_ids: dict[str, str]) -> str:
        # Code of the project is told apart by file; a tool of a library is one tool by its name.
        key = f"{tool.file}|{tool.key}" if tool.origin is ToolOrigin.APPLICATION else tool.key
        known = tool_ids.get(key)
        if known is not None:
            return known
        base = f"tool/{self.scope}/{slug(tool.name)}"
        tool_id, number = base, 1
        while tool_id in self.nodes:
            number += 1
            tool_id = f"{base}-{number}"
        tool_ids[key] = tool_id
        self.nodes[tool_id] = Tool(
            id=tool_id,
            name=tool.name,
            provenance=Provenance.DECLARED,
            origin=tool.origin,
            effect=tool.effect,
            file_access=tool.file_access,
            network_access=tool.network_access,
        )
        for field in ("reads", "writes", "sends_to"):
            self.gap(tool_id, field, TOOL_EFFECTS)
        return tool_id


def _dotted(relative: str) -> list[str] | None:
    """The module path that a file of the run answers to, from its path under the directory."""
    parts = relative.split("/")
    if not parts[-1].endswith(".py"):
        return None
    last = parts[-1].removesuffix(".py")
    parts = parts[:-1] + ([] if last == "__init__" else [last])
    return parts if parts and all(part.isidentifier() for part in parts) else None
