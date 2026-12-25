"""Read Google ADK agents, tools, sub-agents, MCP toolsets and the memory of a runner.

Checked against google-adk 2.17.1. A memory service belongs to a runner, not to an agent: the agents
of `Runner(agent=..., session_service=...)` are the root agent and every agent below it in
`sub_agents`; an agent used as a tool also reaches the memory service of its caller. The ADK API
keys a memory service by `user_id`, so its scope is `user`. A session service keeps state whose
keys start with `user:` or `app:` beyond one session, so whose runs share it is not read from the
code.
"""

import ast
from typing import Any, cast

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, MemoryFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, MemoryScope, ToolOrigin

_MEMORY_SERVICES = frozenset(
    {
        "InMemoryMemoryService",
        "VertexAiMemoryBankService",
        "VertexAiRagMemoryService",
        "SqliteMemoryService",
    }
)
_SESSION_SERVICES = frozenset(
    {
        "InMemorySessionService",
        "DatabaseSessionService",
        "SqliteSessionService",
        "VertexAiSessionService",
    }
)
_WRITES = frozenset({"add_session_to_memory", "add_events_to_memory", "add_memory"})
_FUNCTION_TOOLS = frozenset({"FunctionTool", "LongRunningFunctionTool"})
# Tools that the library ships, as instances (lower case) and as classes. A tool is told apart from
# a function of the project by the name that the file imports from google.adk.
_PLATFORM = {
    "google_search": "google_search",
    "GoogleSearchTool": "google_search",
    "load_memory": "load_memory",
    "load_memory_tool": "load_memory",
    "LoadMemoryTool": "load_memory",
    "preload_memory": "preload_memory",
    "preload_memory_tool": "preload_memory",
    "PreloadMemoryTool": "preload_memory",
    "VertexAiSearchTool": "VertexAiSearchTool",
    "DiscoveryEngineSearchTool": "DiscoveryEngineSearchTool",
    "enterprise_web_search": "enterprise_web_search",
    "EnterpriseWebSearchTool": "enterprise_web_search",
    "google_maps_grounding": "google_maps_grounding",
    "GoogleMapsGroundingTool": "google_maps_grounding",
    "url_context": "url_context",
    "UrlContextTool": "url_context",
    "load_artifacts": "load_artifacts",
    "LoadArtifactsTool": "load_artifacts",
    "exit_loop": "exit_loop",
    "get_user_choice": "get_user_choice",
    "transfer_to_agent": "transfer_to_agent",
    "TransferToAgentTool": "transfer_to_agent",
    "ExampleTool": "ExampleTool",
    "VertexAiLoadProfilesTool": "VertexAiLoadProfilesTool",
}
_READS_MEMORY = frozenset({"load_memory", "preload_memory"})
_TOOLSETS = frozenset({"MCPToolset", "McpToolset"})
_STDIO = frozenset({"StdioConnectionParams"})
_STDIO_SERVER = "StdioServerParameters"
_REMOTE = frozenset(
    {
        "SseConnectionParams",
        "SseServerParams",
        "StreamableHTTPConnectionParams",
        "StreamableHTTPServerParams",
    }
)
SESSION_STATE = (
    "state keys that start with user: or app: outlive a session, so whose runs share this "
    "session service is not read from the code"
)


class AdkReader(SourceReader):
    framework = "adk"
    roots = frozenset({"google.adk"})
    label_argument = "name"
    constructors = frozenset({"Agent", "LlmAgent", "SequentialAgent", "ParallelAgent", "LoopAgent"})
    submodules = frozenset({"agents", "tools", "mcp_tool", "memory", "sessions", "runners", "apps"})

    def _collect_bindings(self) -> None:
        super()._collect_bindings()
        # ADK takes a plain function as a tool, so every function of the module is one.
        for statement in self.tree.body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                self.functions.setdefault(
                    statement.name,
                    ToolFact(
                        statement.name,
                        ToolOrigin.APPLICATION,
                        f"{statement.name}:{statement.lineno}",
                        self.file,
                    ),
                )

    # Agents

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        if call.args or any(item.arg is None for item in call.keywords):
            agent.gaps.update({"tools", DELEGATES})
        for element in self._elements(arguments.get("tools"), agent, "tools"):
            self._tool(element, agent)
        for element in self._elements(arguments.get("sub_agents"), agent, DELEGATES):
            self._delegate(element, agent, as_handoff=True)

    def _delegate(self, element: ast.expr, agent: AgentFact, as_handoff: bool) -> None:
        target = self.agent_of(element)
        if target is None:
            agent.gaps.add(DELEGATES)
            return
        if target not in agent.delegates:
            agent.delegates.append(target)
        if as_handoff and target not in agent.handoffs:
            agent.handoffs.append(target)

    # Tools

    def _tool(self, element: ast.expr, agent: AgentFact) -> None:
        if isinstance(element, ast.Name) and element.id in self.functions:
            agent.tools.append(self.functions[element.id])
            return
        node = self.deref(element)
        if isinstance(node, ast.Name):
            self._named_tool(node.id, agent)
        elif isinstance(node, ast.Call):
            self._called_tool(node, agent)
        elif isinstance(node, ast.Attribute) and self._callee(node) in _PLATFORM:
            # `tools.google_search` with `from google.adk import tools`.
            self._platform(cast(str, self._callee(node)), agent)
        else:
            agent.gaps.add("tools")

    def _named_tool(self, name: str, agent: AgentFact) -> None:
        if name in self.functions:
            agent.tools.append(self.functions[name])
            return
        found = self.imported_fact(name)
        if isinstance(found, ToolFact):
            agent.tools.append(found)
        elif isinstance(found, ServerFact):
            agent.servers.append(found)
        elif name in self.imported and self.imported[name] in _PLATFORM:
            self._platform(self.imported[name], agent)
        elif name in self.other_imports and not name.endswith("Toolset"):
            agent.tools.append(self.shared_tool(name, None))
        else:
            agent.gaps.add("tools")

    def _called_tool(self, call: ast.Call, agent: AgentFact) -> None:
        server = self.servers.get(id(call))
        if server is not None:
            agent.servers.append(server)
            return
        kind = self._callee(call.func)
        name = call.func.id if isinstance(call.func, ast.Name) else None
        if kind in _FUNCTION_TOOLS:
            func = call.args[0] if call.args else _keyword(call, "func")
            if isinstance(func, ast.Name) and func.id in self.functions:
                agent.tools.append(self.functions[func.id])
            else:
                agent.gaps.add("tools")
        elif kind == "AgentTool":
            target = call.args[0] if call.args else _keyword(call, "agent")
            if target is None:
                agent.gaps.add(DELEGATES)
            else:
                self._delegate(target, agent, as_handoff=False)
        elif kind in _PLATFORM:
            self._platform(kind, agent)
        elif name in self.local_classes:
            agent.tools.append(self.shared_tool(name, ToolOrigin.APPLICATION))
        elif name is not None and name in self.other_imports:
            agent.tools.append(self.shared_tool(name, None))
            if name.endswith("Toolset"):
                # A toolset offers as many tools as it holds, which the class name does not list.
                agent.gaps.add("tools")
        else:
            agent.gaps.add("tools")

    def _platform(self, name: str, agent: AgentFact) -> None:
        tool = _PLATFORM[name]
        agent.tools.append(self.shared_tool(tool, ToolOrigin.PLATFORM))
        if tool in _READS_MEMORY:
            agent.loads_memory = True

    # MCP toolsets

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind in _TOOLSETS:
                self._server(call, kind)

    def _server(self, call: ast.Call, kind: str) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        params = arguments.get("connection_params")
        transport, pinned = self._connection(params) if params is not None else (None, None)
        name = self._binding(call) or f"mcp-server-{call.lineno}"
        fact = ServerFact(name, transport, pinned, call.lineno, "tool_filter" in arguments)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _connection(self, node: ast.expr) -> tuple[McpTransport | None, bool | None]:
        """The transport that connection parameters state, and whether a launcher pins a version."""
        node = self.deref(node)
        if not isinstance(node, ast.Call):
            return None, None
        name = _terminal(node.func)
        if name is None or name in self.local_classes:
            return None, None
        if name in _REMOTE:
            return McpTransport.REMOTE, None
        if name in _STDIO:
            inner = node.args[0] if node.args else _keyword(node, "server_params")
            if inner is None:
                return McpTransport.LOCAL_PROCESS, None
            return McpTransport.LOCAL_PROCESS, self._launcher(inner)
        if name == _STDIO_SERVER:
            return McpTransport.LOCAL_PROCESS, self._launcher(node)
        return None, None

    def _launcher(self, node: ast.expr) -> bool | None:
        node = self.deref(node)
        if not isinstance(node, ast.Call) or _terminal(node.func) != _STDIO_SERVER:
            return None
        command_node = node.args[0] if node.args else _keyword(node, "command")
        command = literal(self.deref(command_node)) if command_node is not None else None
        args = _keyword(node, "args")
        if args is None and len(node.args) > 1:
            args = node.args[1]
        values = literal(self.deref(args)) if args is not None else None
        if not isinstance(command, str):
            return None
        return launcher_pins_version(command, cast(Any, values))

    # Memory

    def read_framework(self, calls: list[ast.Call]) -> None:
        self.services: dict[int, MemoryFact] = {}
        for call in calls:
            kind = self._callee(call.func)
            if kind in _MEMORY_SERVICES:
                name = self._binding(call) or f"{kind}-{call.lineno}"
                self.services[id(call)] = MemoryFact(name, [], MemoryScope.USER, writers=[])
            elif kind in _SESSION_SERVICES:
                name = self._binding(call) or f"{kind}-{call.lineno}"
                self.services[id(call)] = MemoryFact(name, [], None, scope_gap=SESSION_STATE)
        self.facts.memories += self.services.values()
        written = [
            call.func.value
            for call in calls
            if isinstance(call.func, ast.Attribute) and call.func.attr in _WRITES
        ]
        for call in calls:
            if self._callee(call.func) == "Runner":
                self._runner(call, written)

    def call_fact(self, call: ast.Call) -> MemoryFact | None:
        return self.services.get(id(call))

    def _service_of(self, node: ast.expr | None) -> MemoryFact | None:
        if node is None:
            return None
        node = self.deref(node)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, MemoryFact) else None
        return self.services.get(id(node)) if isinstance(node, ast.Call) else None

    def _root_of(self, node: ast.expr) -> AgentFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Call) and self._callee(node.func) == "App":
            root = _keyword(node, "root_agent")
            return self.agent_of(root) if root is not None else None
        return None

    def _writes(self, memory: MemoryFact, receivers: list[ast.expr]) -> bool:
        """Whether the file calls a write method on this memory service, or on something that it
        does not resolve, such as the context of a callback."""
        for receiver in receivers:
            target = self._service_of(receiver)
            if target is memory:
                return True
            if target is None and not self._is_service(receiver):
                return True
        return False

    def _is_service(self, node: ast.expr) -> bool:
        node = self.deref(node)
        return isinstance(node, ast.Call) and id(node) in self.services

    def _runner(self, call: ast.Call, written: list[ast.expr]) -> None:
        keywords = {item.arg: item.value for item in call.keywords if item.arg}
        unread = bool(call.args) or any(item.arg is None for item in call.keywords)
        start: AgentFact | None = None
        if "agent" in keywords:
            start = self.agent_of(keywords["agent"])
        elif "app" in keywords:
            start = self._root_of(keywords["app"])
        if start is None or unread:
            # Any agent of the project could be the one that this runner gives its services.
            self.facts.unknown_runs.add(self.framework)
            return
        agents = _reach(start)
        session = self._service_of(keywords.get("session_service"))
        if session is None:
            unread = True
        for agent in agents:
            if session is not None:
                agent.session_linked = True
                if agent not in session.agents:
                    session.agents.append(agent)
            if unread:
                agent.reads_unread = agent.writes_unread = True
        if "memory_service" not in keywords or is_none(keywords["memory_service"]):
            return
        memory = self._service_of(keywords["memory_service"])
        # An agent used as a tool runs with the memory service of its caller, but with a session
        # service of its own, so it is reached here and not above.
        members = _with_tools(start)
        if memory is None:
            for agent in members:
                agent.reads_unread = agent.writes_unread = True
            return
        writes = self._writes(memory, written)
        for agent in members:
            if agent.loads_memory:
                if agent not in memory.agents:
                    memory.agents.append(agent)
            elif "tools" in agent.gaps or any(
                tool.origin is not ToolOrigin.PLATFORM for tool in agent.tools
            ):
                # A function of the project can search the memory through its tool context.
                agent.reads_unread = True
            if not writes:
                agent.writes_unread = True
            elif memory.writers is not None and agent not in memory.writers:
                memory.writers.append(agent)


def _reach(start: AgentFact) -> list[AgentFact]:
    """The agent that starts a run and every agent below it in `sub_agents`."""
    reached: list[AgentFact] = []
    pending = [start]
    while pending:
        agent = pending.pop()
        if agent not in reached:
            reached.append(agent)
            pending.extend(agent.handoffs)
    return reached


def _with_tools(start: AgentFact) -> list[AgentFact]:
    """The agent, its sub-agents and the agents it uses as tools, however deep."""
    reached: list[AgentFact] = []
    pending = [start]
    while pending:
        agent = pending.pop()
        if agent not in reached:
            reached.append(agent)
            pending.extend(agent.delegates)
    return reached


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for item in call.keywords:
        if item.arg == name:
            return item.value
    return None


def _terminal(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else None
