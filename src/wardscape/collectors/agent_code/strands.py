"""Read Strands Agents: agents, tools, Swarm and Graph delegation, session and memory managers and
MCP clients.

The names of the classes and arguments are those of strands-agents 1.71.0 and
bedrock-agentcore 1.x. A session manager belongs to the agent that is given it, or to every member
of the Swarm or Graph that is given it.
"""

import ast
from dataclasses import dataclass, field
from typing import Any, cast

from wardscape.collectors.agent_code.base import (
    DELEGATES,
    SourceReader,
    calls_in_functions,
    is_none,
    literal,
)
from wardscape.collectors.agent_code.facts import AgentFact, MemoryFact, ServerFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, MemoryScope

# The class of a session manager and what is known of where it keeps the session.
_SESSIONS = {
    "FileSessionManager": "stored",
    "S3SessionManager": "stored",
    "AgentCoreMemorySessionManager": "stored",
    "RepositorySessionManager": "unknown",
}
_MEMORY_MANAGER = "MemoryManager"
# Packages that are not Strands but give the classes of a transport or a session manager.
_EXTERNAL_ROOTS = frozenset({"mcp", "bedrock_agentcore"})
_REMOTE_TRANSPORTS = frozenset({"streamablehttp_client", "streamable_http_client", "sse_client"})
# Attributes of an agent whose assignment changes what it reads from its constructor.
_TOOL_MUTATIONS = frozenset({"tool_registry"})
_MEMORY_MUTATIONS = frozenset({"session_manager", "memory_manager"})


@dataclass
class _Builder:
    """A `GraphBuilder`: the agents added to it, by literal id or by the node `add_node` gives."""

    ids: dict[str, AgentFact | None] = field(default_factory=dict[str, AgentFact | None])
    members: list[AgentFact] = field(default_factory=list[AgentFact])
    complete: bool = True
    # The session manager set on the whole graph.
    memory: MemoryFact | None = None
    memory_unread: bool = False


class StrandsReader(SourceReader):
    framework = "strands"
    roots = frozenset({"strands"})
    label_argument = "name"
    fallback_label_argument = "agent_id"
    imported_tools = True
    servers_in_tools = True

    def read_servers(self, calls: list[ast.Call]) -> None:
        self.external: dict[str, str] = {}
        self.sessions: dict[int, MemoryFact] = {}
        for node in ast.walk(self.tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and not node.level
                and node.module.split(".")[0] in _EXTERNAL_ROOTS
            ):
                for alias in node.names:
                    self.external[alias.asname or alias.name] = alias.name
        for call in calls:
            if self._callee(call.func) == "MCPClient":
                self._client(call)

    def read_framework(self, calls: list[ast.Call]) -> None:
        in_function = calls_in_functions(self.tree)
        for call in calls:
            kind = self._manager_class(call.func)
            if kind is not None:
                self._manager(kind, call, id(call) in in_function)
        for call, agent in self.agent_calls:
            self._configure(call, agent)
        self._swarms(calls)
        self._graphs(calls)
        self._mutations_of_constructor()

    def call_fact(self, call: ast.Call) -> MemoryFact | None:
        return self.sessions.get(id(call))

    def _external(self, func: ast.expr) -> str | None:
        """The original name of a function or class imported from `mcp` or `bedrock_agentcore`."""
        if isinstance(func, ast.Name) and func.id not in self.parameters:
            return self.external.get(func.id)
        return None

    # MCP clients

    def _client(self, call: ast.Call) -> None:
        name = self._binding(call) or f"mcp-server-{call.lineno}"
        transport: McpTransport | None = None
        pinned: bool | None = None
        if any(item.arg == "url" for item in call.keywords):
            transport = McpTransport.REMOTE
        factory = (
            self.deref(node) if (node := self.argument(call, "transport_callable", 0)) else None
        )
        if isinstance(factory, ast.Lambda) and isinstance(factory.body, ast.Call):
            opened = factory.body
            kind = self._external(opened.func)
            if kind in _REMOTE_TRANSPORTS:
                transport = McpTransport.REMOTE
            elif kind == "stdio_client":
                transport = McpTransport.LOCAL_PROCESS
                pinned = self._launcher(self.argument(opened, "server", 0))
        # An MCPClient can rename its tools (`prefix`), filter them and reload them while an agent
        # runs, so a saved tool list does not state what the agent sees: the gap stays.
        fact = ServerFact(name, transport, pinned, call.lineno, filtered=True)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _launcher(self, node: ast.expr | None) -> bool | None:
        parameters = self.deref(node) if node is not None else None
        if not isinstance(parameters, ast.Call) or self._external(parameters.func) != (
            "StdioServerParameters"
        ):
            return None
        command = (
            literal(self.deref(value))
            if (value := self.argument(parameters, "command", 0))
            else None
        )
        arguments = (
            literal(self.deref(value)) if (value := self.argument(parameters, "args", 1)) else None
        )
        if not isinstance(command, str):
            return None
        return launcher_pins_version(command, cast(Any, arguments))

    # Session and memory managers

    def _manager_class(self, func: ast.expr) -> str | None:
        name = self._callee(func) or self._external(func)
        return name if name in _SESSIONS or name == _MEMORY_MANAGER else None

    def _manager(self, kind: str, call: ast.Call, inside: bool) -> None:
        name = self._binding(call) or f"{kind}-{call.lineno}"
        scope = None if kind == _MEMORY_MANAGER else self._scope(kind, call, inside)
        fact = MemoryFact(name, [], scope, None)
        self.sessions[id(call)] = fact
        self.facts.memories.append(fact)

    def _scope(self, kind: str, call: ast.Call, inside: bool) -> MemoryScope | None:
        """Whose runs share the session, where the source proves it."""
        if kind == "AgentCoreMemorySessionManager":
            config = self.argument(call, "agentcore_memory_config", 0)
            config = self.deref(config) if config is not None else None
            if not isinstance(config, ast.Call):
                return None
            literal_id = all(
                self.text_of(self.argument(config, field_name))
                for field_name in ("session_id", "actor_id")
            )
        else:
            literal_id = bool(self.text_of(self.argument(call, "session_id", 0)))
        if literal_id and (_SESSIONS[kind] == "stored" or not inside):
            return MemoryScope.SHARED
        return None

    def _memory_of(self, node: ast.expr) -> MemoryFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, MemoryFact) else None
        return self.sessions.get(id(node)) if isinstance(node, ast.Call) else None

    def _configure(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        known = not call.args and all(item.arg is not None for item in call.keywords)
        directory = arguments.get("load_tools_from_directory")
        if directory is not None and not (
            isinstance(directory, ast.Constant) and directory.value is False
        ):
            agent.gaps.add("tools")
        if "plugins" in arguments:
            # A plugin can add memory of its own, as `MemoryManager` does.
            known = False
        session = arguments.get("session_manager")
        if session is not None and not is_none(session):
            memory = self._memory_of(session)
            known = known and memory is not None
            self._link(memory, agent)
        manager = arguments.get("memory_manager")
        if manager is not None and not is_none(manager):
            # Whatever builds the manager, its scope is chosen by the stores it is given.
            memory = self._memory_of(manager)
            if memory is None:
                name = (
                    manager.id if isinstance(manager, ast.Name) else f"memory_manager-{call.lineno}"
                )
                memory = MemoryFact(name, [], None, None)
                self.facts.memories.append(memory)
            self._link(memory, agent)
        agent.memory_known = known

    def _link(self, memory: MemoryFact | None, agent: AgentFact) -> None:
        if memory is not None and agent not in memory.agents:
            memory.agents.append(agent)

    # Delegation

    def _swarms(self, calls: list[ast.Call]) -> None:
        for call in calls:
            if self._callee(call.func) != "Swarm":
                continue
            listed = self.list_of(node) if (node := self.argument(call, "nodes", 0)) else None
            members: list[AgentFact] = []
            complete = listed is not None and not any(item.arg is None for item in call.keywords)
            for element in listed or []:
                member = self.agent_of(element)
                if member is None:
                    complete = False
                elif member not in members:
                    members.append(member)
            for member in members:
                for other in members:
                    if other is not member and other not in member.delegates:
                        member.delegates.append(other)
                if not complete:
                    member.gaps.add(DELEGATES)
            self._graph_memory(call, members, "session_manager")

    def _graph_memory(self, call: ast.Call, members: list[AgentFact], argument: str) -> None:
        """A session manager of a whole Swarm or Graph is read and written by each member."""
        node = self.argument(call, argument)
        if node is None or is_none(node):
            return
        memory = self._memory_of(node)
        for member in members:
            self._link(memory, member)
            if memory is None:
                member.memory_known = False

    def _graphs(self, calls: list[ast.Call]) -> None:
        if "GraphBuilder" not in self.imported.values() and not self.modules:
            return
        builders: dict[int, _Builder] = {}
        for call in calls:
            if self._callee(call.func) == "GraphBuilder":
                builders[id(call)] = _Builder()
        # What `add_node` returns, for an edge that names the node by the value that it was given.
        nodes: dict[int, AgentFact | None] = {}
        methods = [
            (call, call.func.attr)
            for call in calls
            if isinstance(call.func, ast.Attribute)
            and call.func.attr in {"add_node", "add_edge", "set_session_manager"}
        ]
        for call, method in methods:
            builder = self._builder_of(call, builders)
            if method == "add_node":
                self._add_node(call, builder, nodes)
        for call, method in methods:
            builder = self._builder_of(call, builders)
            if method == "add_edge":
                self._add_edge(call, builder, nodes)
            elif method == "set_session_manager" and builder is not None:
                node = self.argument(call, "session_manager", 0)
                memory = self._memory_of(node) if node is not None else None
                builder.memory = memory
                builder.memory_unread = memory is None
        for builder in builders.values():
            for member in builder.members:
                if not builder.complete:
                    member.gaps.add(DELEGATES)
                self._link(builder.memory, member)
                if builder.memory_unread:
                    member.memory_known = False

    def _builder_of(self, call: ast.Call, builders: dict[int, _Builder]) -> _Builder | None:
        receiver = self.deref(call.func.value) if isinstance(call.func, ast.Attribute) else None
        return builders.get(id(receiver)) if isinstance(receiver, ast.Call) else None

    def _add_node(
        self,
        call: ast.Call,
        builder: _Builder | None,
        nodes: dict[int, AgentFact | None],
    ) -> None:
        executor = self.argument(call, "executor", 0)
        member = self.agent_of(executor) if executor is not None else None
        nodes[id(call)] = member
        if builder is None:
            # The graph is built where the file cannot follow, so the agent's edges are not known.
            if member is not None:
                member.gaps.add(DELEGATES)
            return
        name = self.text_of(self.argument(call, "node_id", 1))
        if name:
            builder.ids[name] = member
        if member is None:
            builder.complete = False
        elif member not in builder.members:
            builder.members.append(member)

    def _add_edge(
        self,
        call: ast.Call,
        builder: _Builder | None,
        nodes: dict[int, AgentFact | None],
    ) -> None:
        ends: list[AgentFact | None] = []
        for name, index in (("from_node", 0), ("to_node", 1)):
            node = self.argument(call, name, index)
            ends.append(self._end(node, builder, nodes) if node is not None else None)
        source, target = ends
        if builder is None or source is None or target is None:
            if builder is not None:
                builder.complete = False
            for known in ends:
                if known is not None:
                    known.gaps.add(DELEGATES)
            return
        if target not in source.delegates:
            source.delegates.append(target)

    def _end(
        self,
        node: ast.expr,
        builder: _Builder | None,
        nodes: dict[int, AgentFact | None],
    ) -> AgentFact | None:
        name = self.text_of(node)
        if name is not None:
            return builder.ids.get(name) if builder is not None else None
        node = self.deref(node)
        return nodes.get(id(node)) if isinstance(node, ast.Call) else None

    # Changes after the agent's creation

    def _mutations_of_constructor(self) -> None:
        bound = {
            name: self.agents[id(value)]
            for name, value in self.values.items()
            if isinstance(value, ast.Call) and id(value) in self.agents
        }
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
                continue
            agent = bound.get(node.value.id)
            if agent is None:
                continue
            if node.attr in _TOOL_MUTATIONS:
                agent.gaps.add("tools")
            elif node.attr in _MEMORY_MUTATIONS and isinstance(node.ctx, ast.Store):
                agent.memory_known = False
