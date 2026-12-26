"""Read smolagents agents, tools, managed agents, MCP clients and code execution.

Checked against smolagents 1.26.0. A `CodeAgent` runs the Python that its model writes, so it is
given a tool with the effect `code_execution`; what bounds that code is stated only where the
source states it. Agent memory (`agent.memory`, `run(reset=False)`) is not read: the memory gaps of
an agent stay.
"""

import ast
from typing import Any

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import FileAccess, McpTransport, NetworkAccess, ToolEffect, ToolOrigin

# Tools of the library, by class, and the name that the agent calls them by.
_LIBRARY_TOOLS = {
    "DuckDuckGoSearchTool": "web_search",
    "GoogleSearchTool": "web_search",
    "ApiWebSearchTool": "web_search",
    "WebSearchTool": "web_search",
    "VisitWebpageTool": "visit_webpage",
    "WikipediaSearchTool": "wikipedia_search",
    "SpeechToTextTool": "transcriber",
    "UserInputTool": "user_input",
    "FinalAnswerTool": "final_answer",
}
_INTERPRETER = "PythonInterpreterTool"
_INTERPRETER_NAME = "python_interpreter"
_EXECUTOR = "python_executor"
_STDIO = "StdioServerParameters"
_LOCAL = "local"
_ANY_IMPORT = "*"


class SmolagentsReader(SourceReader):
    framework = "smolagents"
    roots = frozenset({"smolagents"})
    submodules = frozenset({"agents", "tools", "default_tools", "mcp_client"})
    constructors = frozenset({"CodeAgent", "ToolCallingAgent"})

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        return ("tools", "model")

    # Tools

    def _elements(self, node: ast.expr | None, agent: AgentFact, gap: str) -> list[ast.expr]:
        if gap != "tools" or node is None or is_none(node):
            return super()._elements(node, agent, gap)
        return self._tool_elements(node, agent, 0)

    def _tool_elements(self, node: ast.expr, agent: AgentFact, depth: int) -> list[ast.expr]:
        """The tools of a list; the tools of an MCP client are read as the server they come from."""
        node = self.deref(node)
        if depth > 4:
            agent.gaps.add("tools")
            return []
        if isinstance(node, ast.List | ast.Tuple):
            found: list[ast.expr] = []
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    found += self._tool_elements(element.value, agent, depth + 1)
                else:
                    found.append(element)
            return found
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._tool_elements(node.left, agent, depth + 1) + self._tool_elements(
                node.right, agent, depth + 1
            )
        server = self._server_of(self._client_of(node))
        if server is None:
            agent.gaps.add("tools")
        elif server not in agent.servers:
            agent.servers.append(server)
        return []

    @staticmethod
    def _client_of(node: ast.expr) -> ast.expr:
        """The client that `client.tools`, `client.get_tools()` or the client itself stands for."""
        if isinstance(node, ast.Attribute) and node.attr == "tools":
            return node.value
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get_tools"
        ):
            return node.func.value
        return node

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "from_space":
            # A Hugging Face Space runs elsewhere under its owner's control.
            name = self.text_of(self.argument(node, "name"))
            if name is None or self._callee(node.func.value) != "Tool":
                return False
            self._add(agent, ToolFact(name, ToolOrigin.THIRD_PARTY, f"space:{name}"))
            return True
        kind = self._callee(node.func)
        if kind in _LIBRARY_TOOLS:
            self._add(agent, self._library(kind))
            return True
        if kind == _INTERPRETER:
            self._interpreter(
                node, agent, _INTERPRETER_NAME, self.argument(node, "authorized_imports"), True
            )
            return True
        return False

    def _library(self, kind: str) -> ToolFact:
        return self.tools.setdefault(kind, ToolFact(_LIBRARY_TOOLS[kind], None, kind))

    @staticmethod
    def _add(agent: AgentFact, tool: ToolFact) -> None:
        if tool not in agent.tools:
            agent.tools.append(tool)

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        super()._arguments(call, agent)
        kind = self._callee(call.func)
        for element in self._elements(self.argument(call, "managed_agents"), agent, DELEGATES):
            target = self.agent_of(element)
            if target is None:
                agent.gaps.add(DELEGATES)
            elif target not in agent.delegates:
                agent.delegates.append(target)
        self._base_tools(call, agent, kind == "ToolCallingAgent")
        if kind == "CodeAgent":
            self._code_agent(call, agent)

    def _base_tools(self, call: ast.Call, agent: AgentFact, interpreter: bool) -> None:
        """`add_base_tools=True` adds a web search and a page reader, and for a `ToolCallingAgent`
        also a Python interpreter."""
        node = self.argument(call, "add_base_tools")
        if node is None:
            return
        value = literal(self.deref(node))
        if value is True:
            self._add(agent, self._library("DuckDuckGoSearchTool"))
            self._add(agent, self._library("VisitWebpageTool"))
            if interpreter:
                self._interpreter(call, agent, _INTERPRETER_NAME, None, True)
        elif value is not False and not is_none(node):
            agent.gaps.add("tools")

    # Code execution

    def _code_agent(self, call: ast.Call, agent: AgentFact) -> None:
        kind = self.argument(call, "executor_type")
        executor = self.argument(call, "executor")
        local = (kind is None or self.text_of(kind) == _LOCAL) and (
            executor is None or is_none(executor)
        )
        imports = self.argument(call, "additional_authorized_imports")
        self._interpreter(call, agent, _EXECUTOR, imports, local)

    def _interpreter(
        self, call: ast.Call, agent: AgentFact, name: str, imports: ast.expr | None, local: bool
    ) -> None:
        """The tool that stands for the code that the model writes and the agent runs.

        The interpreter of the library only checks imports; it is no sandbox, so `"*"` leaves the
        code every file and host that the process reaches. A container or remote sandbox is bounded
        by how it is set up, which the source states only in `executor_kwargs`, so it stays unknown.
        """
        authorized = literal(self.deref(imports)) if imports is not None else None
        everything = local and isinstance(authorized, list) and _ANY_IMPORT in authorized
        tool = ToolFact(
            name,
            ToolOrigin.APPLICATION,
            f"{name}:{call.lineno}:{call.col_offset}",
            self.file,
            ToolEffect.CODE_EXECUTION,
            FileAccess.FULL if everything else None,
            NetworkAccess.OPEN if everything else None,
        )
        self._add(agent, tool)

    # MCP clients

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            func = call.func
            client = self._callee(func) == "MCPClient"
            collection = (
                isinstance(func, ast.Attribute)
                and func.attr == "from_mcp"
                and self._callee(func.value) == "ToolCollection"
            )
            if client or collection:
                self._mcp_client(call)

    def _mcp_client(self, call: ast.Call) -> None:
        parameters = self.argument(call, "server_parameters", 0)
        node = self.deref(parameters) if parameters is not None else None
        if isinstance(node, ast.List | ast.Tuple):
            self.facts.notes.append("connects several MCP servers at once")
            return
        transport: McpTransport | None = None
        pinned: bool | None = None
        if isinstance(node, ast.Call) and _name_of(node.func) == _STDIO:
            transport = McpTransport.LOCAL_PROCESS
            command = self.text_of(self.argument(node, "command", 0))
            values = self.argument(node, "args", 1)
            listed: Any = literal(self.deref(values)) if values is not None else None
            pinned = launcher_pins_version(command, listed) if command else None
        elif isinstance(node, ast.Dict) and any(
            isinstance(key, ast.Constant) and key.value == "url" for key in node.keys
        ):
            transport = McpTransport.REMOTE
        name = self._binding(call) or f"mcp-server-{call.lineno}"
        fact = ServerFact(name, transport, pinned, call.lineno)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)


def _name_of(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else None
