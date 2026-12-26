"""Read Pydantic AI agents, tools, toolsets, capabilities and MCP toolsets.

Checked against pydantic-ai-slim 2.84.0 and fastmcp-slim 4.2.11. Pydantic AI has no session object:
the message history of a conversation is passed to each run, so the memory of an agent is not read
here and its memory gaps stay. An agent reaches another agent through a tool that runs it, so
delegation is read from the body of the tools that the file defines.
"""

import ast
from typing import Any, cast

from wardscape.collectors.agent_code.base import SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolOrigin

_TOOL_DECORATORS = frozenset({"tool", "tool_plain"})
_RUNS = frozenset({"run", "run_sync", "run_stream", "run_stream_sync", "run_stream_events", "iter"})
# Tools that the library ships as a function or class that an agent lists in `tools`.
_COMMON_TOOLS = frozenset(
    {
        "duckduckgo_search_tool",
        "tavily_search_tool",
        "exa_search_tool",
        "exa_find_similar_tool",
        "exa_get_contents_tool",
        "exa_answer_tool",
        "web_fetch_tool",
        "x_search_tool",
        "image_generation_tool",
        "DuckDuckGoSearchTool",
        "TavilySearchTool",
        "ExaSearchTool",
        "ExaFindSimilarTool",
        "ExaGetContentsTool",
        "ExaAnswerTool",
    }
)
# Tools that the model provider runs, given to an agent as `NativeTool(WebSearchTool())`.
_NATIVE_TOOLS = frozenset(
    {
        "WebSearchTool",
        "XSearchTool",
        "CodeExecutionTool",
        "WebFetchTool",
        "ImageGenerationTool",
        "MemoryTool",
        "ComputerTool",
        "FileSearchTool",
        "AdvisorTool",
    }
)
# Capabilities that give an agent a tool of the library, by the name of the tool.
_CAPABILITY_TOOLS = {
    "WebSearch": "web_search",
    "WebFetch": "web_fetch",
    "XSearch": "x_search",
    "ImageGeneration": "image_generation",
}
# Capabilities whose tools are files and commands of the machine that runs the agent.
_WORKSPACES = {"LocalWorkspace": "local_workspace", "WindowsWorkspace": "windows_workspace"}
# Capabilities that change how a run is made and neither add, remove nor rename a tool.
_NEUTRAL_CAPABILITIES = frozenset(
    {
        "BatchModelRequests",
        "Caching",
        "Citations",
        "FileUnderstanding",
        "IncludeToolReturnSchemas",
        "Instrumentation",
        "ModelFallback",
        "ModelFromCredentials",
        "ModelInstructions",
        "NativeCompaction",
        "ProcessEventStream",
        "ProcessHistory",
        "RaiseContentFilterError",
        "ReinjectSystemPrompt",
        "ResolveModelId",
        "RetryOnModelErrors",
        "SelectModel",
        "Thinking",
        "UseThreadExecutor",
    }
)
_REMOTE_TRANSPORTS = frozenset({"StreamableHttpTransport", "SSETransport", "WSTransport"})
_LOCAL_TRANSPORTS = frozenset(
    {
        "PythonStdioTransport",
        "NodeStdioTransport",
        "UvStdioTransport",
        "FastMCPStdioTransport",
    }
)
_SERVERS = frozenset({"MCPToolset", "MCP", "MCPServerTool"})
_PLAIN_TOOLSETS = frozenset({"FunctionToolset", "CombinedToolset", "ExternalToolset"})


class PydanticAIReader(SourceReader):
    framework = "pydantic_ai"
    roots = frozenset({"pydantic_ai"})
    submodules = frozenset(
        {"mcp", "tools", "toolsets", "capabilities", "native_tools", "common_tools", "agent"}
    )
    imported_tools = True
    constructors = frozenset({"Agent"})

    def __init__(self, *arguments: Any) -> None:
        super().__init__(*arguments)
        # The tools that each `FunctionToolset` call holds, and whether some were not read.
        self.toolsets: dict[int, tuple[list[ToolFact], bool]] = {}
        # The function that defines each tool of this file, to find the agents that a tool runs.
        self.bodies: dict[int, ast.FunctionDef | ast.AsyncFunctionDef] = {}

    def _callee(self, node: ast.expr) -> str | None:
        # `Agent[Deps, str](...)` names the class through a subscript.
        if isinstance(node, ast.Subscript):
            node = node.value
        return super()._callee(node)

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        return ("model",)

    def _collect_bindings(self) -> None:
        super()._collect_bindings()
        # Pydantic AI takes a plain function as a tool, so every function of the module is one.
        for statement in self.tree.body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                fact = self.functions.setdefault(
                    statement.name,
                    ToolFact(
                        statement.name,
                        ToolOrigin.APPLICATION,
                        f"{statement.name}:{statement.lineno}",
                        self.file,
                    ),
                )
                self.bodies[id(fact)] = statement

    # Tools

    def _function_tool(self, node: ast.expr) -> ToolFact | None:
        """The tool that a function of the project, or `Tool(function)`, stands for."""
        node = self.deref(node)
        if isinstance(node, ast.Name):
            if node.id in self.functions:
                return self.functions[node.id]
            found = self.imported_fact(node.id)
            return found if isinstance(found, ToolFact) else None
        if isinstance(node, ast.Call) and self._is_tool_class(node.func):
            function = node.args[0] if node.args else self.argument(node, "function")
            if function is None and isinstance(node.func, ast.Attribute):
                function = self.argument(node, "function")
            return self._function_tool(function) if function is not None else None
        return None

    def _is_tool_class(self, func: ast.expr) -> bool:
        if isinstance(func, ast.Attribute) and func.attr == "from_schema":
            func = func.value
        return self._callee(func) == "Tool"

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if self._is_tool_class(node.func):
            tool = self._function_tool(node)
            if tool is None:
                agent.gaps.add("tools")
            else:
                self._add_tool(agent, tool)
            return True
        kind = self._callee(node.func)
        if kind in _COMMON_TOOLS:
            self._add_tool(agent, self.shared_tool(kind, ToolOrigin.PLATFORM))
            return True
        return False

    @staticmethod
    def _add_tool(agent: AgentFact, tool: ToolFact) -> None:
        if tool not in agent.tools:
            agent.tools.append(tool)

    # Toolsets and capabilities

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        super()._arguments(call, agent)
        for element in self._elements(self.argument(call, "toolsets"), agent, "tools"):
            self._toolset(element, agent)
        for element in self._elements(self.argument(call, "capabilities"), agent, "tools"):
            self._capability(element, agent)

    def _toolset(self, element: ast.expr, agent: AgentFact, depth: int = 0) -> None:
        node = self.deref(element)
        server = self._server_of(node)
        if server is not None:
            if server not in agent.servers:
                agent.servers.append(server)
            return
        if depth > 4 or not isinstance(node, ast.Call):
            agent.gaps.add("tools")
            return
        held = self.toolsets.get(id(node))
        if held is not None:
            for tool in held[0]:
                self._add_tool(agent, tool)
            if held[1]:
                agent.gaps.add("tools")
            return
        kind = self._callee(node.func)
        if kind == "CombinedToolset":
            members = node.args[0] if node.args else self.argument(node, "toolsets")
            for member in self._elements(members, agent, "tools"):
                self._toolset(member, agent, depth + 1)
            return
        # A wrapper may filter, prefix or rename the tools it holds, so what it holds is linked and
        # the names stay a gap.
        wrapped: ast.expr | None = None
        if isinstance(node.func, ast.Attribute):
            wrapped = node.func.value
        elif kind is not None and kind.endswith("Toolset") and kind not in _PLAIN_TOOLSETS:
            wrapped = node.args[0] if node.args else self.argument(node, "wrapped")
        agent.gaps.add("tools")
        if wrapped is not None:
            self._toolset(wrapped, agent, depth + 1)

    def _capability(self, element: ast.expr, agent: AgentFact) -> None:
        node = self.deref(element)
        server = self._server_of(node)
        if server is not None:
            if server not in agent.servers:
                agent.servers.append(server)
            return
        kind = self._callee(node.func) if isinstance(node, ast.Call) else None
        if not isinstance(node, ast.Call) or kind is None:
            agent.gaps.add("tools")
        elif kind in _CAPABILITY_TOOLS:
            self._add_tool(agent, self.shared_tool(_CAPABILITY_TOOLS[kind], ToolOrigin.PLATFORM))
        elif kind in _WORKSPACES:
            self._add_tool(agent, self.shared_tool(_WORKSPACES[kind], ToolOrigin.PLATFORM))
            agent.gaps.add("tools")
        elif kind == "NativeTool":
            self._native(node, agent)
        elif kind == "Toolset":
            toolset = node.args[0] if node.args else self.argument(node, "toolset")
            if toolset is None:
                agent.gaps.add("tools")
            else:
                self._toolset(toolset, agent)
        elif kind not in _NEUTRAL_CAPABILITIES:
            agent.gaps.add("tools")

    def _native(self, call: ast.Call, agent: AgentFact) -> None:
        tool = call.args[0] if call.args else self.argument(call, "tool")
        node = self.deref(tool) if tool is not None else None
        server = self._server_of(node) if node is not None else None
        if server is not None:
            agent.servers.append(server)
        elif isinstance(node, ast.Call) and self._callee(node.func) in _NATIVE_TOOLS:
            name = cast(str, self._callee(node.func))
            self._add_tool(agent, self.shared_tool(name, ToolOrigin.PLATFORM))
        else:
            agent.gaps.add("tools")

    # Tools that are registered with a decorator, and the toolsets that hold them

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind in _SERVERS:
                self._server(call, kind)
            elif kind == "FunctionToolset":
                self._function_toolset(call)
        for statement in self._functions():
            for receiver, _ in self._registrations(statement):
                held = self.toolsets.get(id(self.deref(receiver)))
                if held is not None:
                    held[0].append(self._fact_of_function(statement))

    def _function_toolset(self, call: ast.Call) -> None:
        tools: list[ToolFact] = []
        unread = any(isinstance(item, ast.Starred) for item in call.args)
        unread = unread or any(item.arg is None for item in call.keywords)
        source = call.args[0] if call.args else self.argument(call, "tools")
        if source is not None and not is_none(source):
            elements = self.list_of(source)
            for element in elements or []:
                tool = self._function_tool(element)
                if tool is None:
                    unread = True
                elif tool not in tools:
                    tools.append(tool)
            unread = unread or elements is None
        self.toolsets[id(call)] = (tools, unread)

    def _functions(self) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
        return [
            node
            for node in ast.walk(self.tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        ]

    def _registrations(
        self, function: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> list[tuple[ast.expr, str]]:
        """The `@x.tool`, `@x.tool_plain(...)` and `@x.toolset` decorators of a function."""
        found: list[tuple[ast.expr, str]] = []
        for decorator in function.decorator_list:
            base = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(base, ast.Attribute) and base.attr in (_TOOL_DECORATORS | {"toolset"}):
                found.append((base.value, base.attr))
        return found

    def _fact_of_function(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> ToolFact:
        module_level = self.functions.get(function.name)
        if module_level is not None and self.bodies.get(id(module_level)) is function:
            return module_level
        fact = ToolFact(
            function.name,
            ToolOrigin.APPLICATION,
            f"{function.name}:{function.lineno}",
            self.file,
        )
        self.bodies[id(fact)] = function
        return fact

    # MCP servers

    def _server(self, call: ast.Call, kind: str) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        origin: ToolOrigin | None = None
        transport: McpTransport | None = None
        pinned: bool | None = None
        if kind == "MCPServerTool" or (kind == "MCP" and self.text_of(arguments.get("url"))):
            transport = McpTransport.REMOTE
        else:
            client = arguments.get("local") if kind == "MCP" else None
            if kind == "MCPToolset":
                client = call.args[0] if call.args else arguments.get("client")
            if client is not None:
                transport, pinned, origin = self._client(client)
        name = self.text_of(arguments.get("id")) or self._binding(call)
        fact = ServerFact(
            name or f"mcp-server-{call.lineno}", transport, pinned, call.lineno, origin=origin
        )
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _client(self, node: ast.expr) -> tuple[McpTransport | None, bool | None, ToolOrigin | None]:
        """What the first argument of `MCPToolset` states about the connection: a URL, a script, a
        transport of fastmcp, a `Client` or an in-process server."""
        node = self.deref(node)
        text = self.text_of(node)
        if text is not None:
            if text.lower().startswith(("http://", "https://")):
                return McpTransport.REMOTE, None, None
            return McpTransport.LOCAL_PROCESS, None, None
        if not isinstance(node, ast.Call):
            return None, None, None
        name = _terminal(node.func)
        if name is None or name in self.local_classes:
            return None, None, None
        if name == "Client":
            inner = node.args[0] if node.args else self.argument(node, "transport")
            return self._client(inner) if inner is not None else (None, None, None)
        if name == "FastMCP":
            return McpTransport.IN_PROCESS, None, ToolOrigin.APPLICATION
        if name in _REMOTE_TRANSPORTS:
            return McpTransport.REMOTE, None, None
        if name in _LOCAL_TRANSPORTS:
            return McpTransport.LOCAL_PROCESS, None, None
        if name == "StdioTransport":
            command = self.text_of(self.argument(node, "command", 0))
            args = self.argument(node, "args", 1)
            values = literal(self.deref(args)) if args is not None else None
            pinned = launcher_pins_version(command, cast(Any, values)) if command else None
            return McpTransport.LOCAL_PROCESS, pinned, None
        if name in ("NpxStdioTransport", "UvxStdioTransport"):
            package = self.text_of(
                self.argument(node, "package" if "Npx" in name else "tool_name", 0)
            )
            launcher, values = ("npx", [package]) if "Npx" in name else ("uvx", [package])
            origin_package = self.text_of(self.argument(node, "from_package"))
            if origin_package is not None:
                values = ["--from", origin_package]
            pinned = launcher_pins_version(launcher, values) if package else None
            return McpTransport.LOCAL_PROCESS, pinned, None
        return None, None, None

    # What is read once the agents are

    def read_framework(self, calls: list[ast.Call]) -> None:
        registered = {
            id(item) for function in self._functions() for item in function.decorator_list
        }
        for function in self._functions():
            for receiver, attribute in self._registrations(function):
                self._register(function, receiver, attribute)
        for call in calls:
            func = call.func
            if not isinstance(func, ast.Attribute) or id(call) in registered:
                continue
            if func.attr in _TOOL_DECORATORS and (agent := self.agent_of(func.value)) is not None:
                tool = self._function_tool(call.args[0]) if call.args else None
                if tool is None:
                    agent.gaps.add("tools")
                else:
                    self._add_tool(agent, tool)
            elif func.attr.startswith("from_") and self._callee(func.value) == "Agent":
                self.facts.notes.append("builds an Agent from a specification that is not read")
        self._delegation()

    def _register(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        receiver: ast.expr,
        attribute: str,
    ) -> None:
        agent = self.agent_of(receiver)
        if agent is None:
            owner = self.deref(receiver)
            if id(owner) not in self.toolsets and self._outside(owner):
                self.facts.notes.append("registers a tool on an agent that is not read")
            return
        if attribute == "toolset":
            # A function that returns a toolset when the run starts.
            agent.gaps.add("tools")
        else:
            self._add_tool(agent, self._fact_of_function(function))

    def _outside(self, node: ast.expr) -> bool:
        """Whether a receiver is a name that this file takes from elsewhere."""
        if isinstance(node, ast.Name):
            return (
                node.id in self.parameters
                or node.id in self.other_imports
                or node.id in self.foreign
            )
        return False

    def _delegation(self) -> None:
        """An agent delegates to the agent that one of its tools runs."""
        for agent in self.facts.agents:
            for tool in agent.tools:
                body = self.bodies.get(id(tool))
                if body is None:
                    continue
                for node in ast.walk(body):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _RUNS
                    ):
                        target = self.agent_of(node.func.value)
                        if (
                            target is not None
                            and target is not agent
                            and target not in agent.delegates
                        ):
                            agent.delegates.append(target)


def _terminal(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else None
