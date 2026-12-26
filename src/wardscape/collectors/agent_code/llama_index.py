"""Read LlamaIndex agents, tools, handoffs, MCP tool lists and the indexes that tools retrieve from.

Checked against llama-index-core 0.14.26 and llama-index-tools-mcp 0.7.0. An agent is a
`FunctionAgent`, `ReActAgent` or `CodeActAgent`, or the single agent that
`AgentWorkflow.from_tools_or_functions` makes. Agents hand off to each other only inside an
`AgentWorkflow`, by the names in `can_handoff_to`. A `QueryEngineTool` or `RetrieverTool` retrieves
from the index that its engine or retriever is made from; that index is a knowledge source, and what
it holds is not read. Memory (`Memory`, `ChatMemoryBuffer`, a `Context`) is not read, so the memory
gaps of an agent stay.
"""

import ast
from typing import Any

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, KnowledgeFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolEffect, ToolOrigin

_FROM_TOOLS = "AgentWorkflow.from_tools_or_functions"
_TOOL_LISTS = frozenset({"to_tool_list", "to_tool_list_async", "fetch_tools"})
_URL_TOOLS = frozenset({"get_tools_from_mcp_url", "aget_tools_from_mcp_url"})
_ENGINES = frozenset({"as_query_engine", "as_retriever", "as_chat_engine"})
# The names that the library gives a retrieval tool that is not named.
_RETRIEVAL_TOOLS = {"QueryEngineTool": "query_engine_tool", "RetrieverTool": "retriever_tool"}
_RETRIEVED_ARGUMENT = {"QueryEngineTool": "query_engine", "RetrieverTool": "retriever"}
_CODE_EXECUTION = "code_execute"
_REMOTE_PREFIXES = ("http://", "https://")


class LlamaIndexReader(SourceReader):
    framework = "llama_index"
    roots = frozenset({"llama_index"})
    submodules = frozenset({"workflow", "tools", "agent"})
    imported_tools = True
    constructors = frozenset({"FunctionAgent", "ReActAgent", "CodeActAgent", _FROM_TOOLS})

    def __init__(self, *arguments: Any) -> None:
        super().__init__(*arguments)
        # The agent names that each agent may hand off to; None where it may hand off to all.
        self.handoff_names: dict[int, list[str] | None] = {}
        self.defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.sources: dict[int, KnowledgeFact] = {}

    def _callee(self, node: ast.expr) -> str | None:
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "from_tools_or_functions"
            and super()._callee(node.value) == "AgentWorkflow"
        ):
            return _FROM_TOOLS
        return super()._callee(node)

    def _kind(self, func: ast.expr) -> tuple[str | None, str | None]:
        """The class that a call names and the class method it calls, as `(class, method)`."""
        direct = super()._callee(func)
        if direct is not None:
            return direct, None
        if isinstance(func, ast.Attribute):
            return super()._callee(func.value), func.attr
        return None, None

    def _binding(self, call: ast.Call) -> str | None:
        # `tools = await aget_tools_from_mcp_url(...)` binds the awaited call.
        for name, value in self.values.items():
            if (value.value if isinstance(value, ast.Await) else value) is call:
                return name
        return None

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        return ("tools",) if self._callee(call.func) == _FROM_TOOLS else ()

    # Plain functions are tools: LlamaIndex has no decorator that marks one.

    def _collect_bindings(self) -> None:
        super()._collect_bindings()
        for statement in self.tree.body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                self.defs[statement.name] = statement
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

    def configure_agent(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        agent.knowledge_known = True
        agent.declared_name = self.text_of(arguments.get("name"))
        handoff = arguments.get("can_handoff_to")
        names: list[str] | None = None
        if handoff is not None and not is_none(handoff):
            listed = literal(self.deref(handoff))
            if isinstance(listed, list) and all(isinstance(item, str) for item in listed):  # pyright: ignore[reportUnknownVariableType]
                names = list(listed)  # pyright: ignore[reportUnknownArgumentType]
            else:
                names = []
                agent.gaps.add(DELEGATES)
        self.handoff_names[id(agent)] = names
        retriever = arguments.get("tool_retriever")
        if retriever is not None and not is_none(retriever):
            # Tools that a retriever picks at run time are not in the source.
            agent.gaps.add("tools")

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        super()._arguments(call, agent)
        kind = self._callee(call.func)
        if kind == _FROM_TOOLS:
            keyword = self.argument(call, "tools_or_functions")
            for element in self._elements(keyword, agent, "tools"):
                self._tool(element, agent)
        if kind == "CodeActAgent":
            # The code that the model writes runs in `code_execute_fn`, which the source does not
            # bound, so its file and network access stay unknown.
            self._add(
                agent,
                ToolFact(
                    _CODE_EXECUTION,
                    ToolOrigin.APPLICATION,
                    f"{_CODE_EXECUTION}:{call.lineno}:{call.col_offset}",
                    self.file,
                    ToolEffect.CODE_EXECUTION,
                ),
            )

    @staticmethod
    def _add(agent: AgentFact, tool: ToolFact) -> None:
        if tool not in agent.tools:
            agent.tools.append(tool)

    # Tools

    def _elements(self, node: ast.expr | None, agent: AgentFact, gap: str) -> list[ast.expr]:
        if gap != "tools" or node is None or is_none(node):
            return super()._elements(node, agent, gap)
        return self._tool_elements(node, agent, 0)

    def _tool_elements(self, node: ast.expr, agent: AgentFact, depth: int) -> list[ast.expr]:
        """The tools of a list; a list that a tool spec or an MCP call returns is read whole."""
        node = self.deref(self._awaited(node))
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
        if not self._tool_list(node, agent):
            agent.gaps.add("tools")
        return []

    @staticmethod
    def _awaited(node: ast.expr) -> ast.expr:
        return node.value if isinstance(node, ast.Await) else node

    def _tool_list(self, node: ast.expr, agent: AgentFact) -> bool:
        """The tools that `spec.to_tool_list()` or an MCP url call returns."""
        if not isinstance(node, ast.Call):
            return False
        if self._callee(node.func) in _URL_TOOLS:
            return self._use(self.servers.get(id(node)), agent)
        if not isinstance(node.func, ast.Attribute) or node.func.attr not in _TOOL_LISTS:
            return False
        spec = self.deref(self._awaited(self.deref(node.func.value)))
        if not isinstance(spec, ast.Call):
            return False
        kind = self._callee(spec.func)
        if kind == "McpToolSpec":
            return self._use(self.servers.get(id(spec)), agent)
        name = kind or (spec.func.id if isinstance(spec.func, ast.Name) else None)
        if name is not None and name.endswith("ToolSpec") and (kind or name in self.other_imports):
            # A tool spec of a package gives several tools; they are named by the spec.
            self._add(agent, self.shared_tool(name, None))
            return True
        return False

    @staticmethod
    def _use(server: ServerFact | None, agent: AgentFact) -> bool:
        if server is None:
            return False
        if server not in agent.servers:
            agent.servers.append(server)
        return True

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if not isinstance(node, ast.Call):
            return False
        kind, method = self._kind(node.func)
        if method not in (None, "from_defaults"):
            return False
        if kind == "FunctionTool":
            return self._function_tool(node, agent)
        if kind in _RETRIEVAL_TOOLS:
            self._retrieval_tool(node, kind, agent)
            return True
        return False

    def _tool_name(self, call: ast.Call) -> str | None:
        name = self.text_of(self.argument(call, "name"))
        if name is not None:
            return name
        metadata = self.argument(call, "metadata")
        node = self.deref(metadata) if metadata is not None else None
        if isinstance(node, ast.Call):
            return self.text_of(self.argument(node, "name", 0))
        return None

    def _function_tool(self, call: ast.Call, agent: AgentFact) -> bool:
        name = self._tool_name(call)
        function = self.argument(call, "fn", 0) or self.argument(call, "async_fn")
        node = self.deref(function) if function is not None else None
        known = None
        if isinstance(node, ast.Name):
            known = self.functions.get(node.id) or self.imported_fact(node.id)
        if isinstance(known, ToolFact):
            known = (
                known
                if name in (None, known.name)
                # A tool that renames a function is another tool than the function itself.
                else ToolFact(name, known.origin, f"{known.key}|{name}", known.file)
            )
            self._add(agent, known)
            return True
        if name is None:
            return False
        self._add(agent, self.shared_tool(name, None))
        return True

    def _retrieval_tool(self, call: ast.Call, kind: str, agent: AgentFact) -> None:
        name = self._tool_name(call) or _RETRIEVAL_TOOLS[kind]
        key = f"{kind}:{self.file}:{call.lineno}:{call.col_offset}"
        self._add(agent, self.tools.setdefault(key, ToolFact(name, None, key)))
        retrieved = self.argument(call, _RETRIEVED_ARGUMENT[kind], 0)
        source = self._source_of(retrieved) if retrieved is not None else None
        if source is None:
            agent.gaps.add("knowledge")
        elif source not in agent.knowledge:
            agent.knowledge.append(source)

    def _source_of(self, node: ast.expr) -> KnowledgeFact | None:
        """The index that `index.as_query_engine()` or `index.as_retriever()` reads."""
        node = self.deref(node)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _ENGINES
        ):
            return self._index(node.func.value)
        return None

    def _index(self, node: ast.expr) -> KnowledgeFact | None:
        node = self.deref(node)
        if not isinstance(node, ast.Call):
            return None
        kind, method = self._kind(node.func)
        built = (
            kind is not None and kind.endswith("Index") and (method or "from_").startswith("from_")
        )
        if not built and kind != "load_index_from_storage":
            return None
        if id(node) not in self.sources:
            name = self._binding(node) or f"{kind}-{node.lineno}"
            self.sources[id(node)] = KnowledgeFact(name, node.lineno)
        return self.sources[id(node)]

    def _tool(self, element: ast.expr, agent: AgentFact) -> None:
        super()._tool(element, agent)
        for target in self._runs(element):
            if target not in agent.delegates:
                agent.delegates.append(target)

    def _runs(self, element: ast.expr) -> list[AgentFact]:
        """The agents of this file that a function tool runs, by `agent.run(...)` in its body."""
        node = self.deref(element)
        if isinstance(node, ast.Call) and self._kind(node.func)[0] == "FunctionTool":
            function = self.argument(node, "fn", 0) or self.argument(node, "async_fn")
            node = self.deref(function) if function is not None else node
        if isinstance(node, ast.Attribute) and node.attr == "run":
            found = self.agent_of(node.value)
            return [found] if found is not None else []
        if not isinstance(node, ast.Name) or node.id not in self.defs:
            return []
        agents: list[AgentFact] = []
        for item in ast.walk(self.defs[node.id]):
            if (
                isinstance(item, ast.Call)
                and isinstance(item.func, ast.Attribute)
                and item.func.attr == "run"
                and (found := self.agent_of(item.func.value)) is not None
            ):
                agents.append(found)
        return agents

    # MCP tool lists

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind == "McpToolSpec":
                self._spec(call)
            elif kind in _URL_TOOLS:
                self._url(call)

    def _spec(self, call: ast.Call) -> None:
        client = self.argument(call, "client", 0)
        transport, pinned = self._client(self.deref(client)) if client is not None else (None, None)
        allowed = self.argument(call, "allowed_tools")
        filtered = allowed is not None and not is_none(allowed)
        self._mcp(call, transport, pinned, filtered)

    def _url(self, call: ast.Call) -> None:
        target = self.text_of(self.argument(call, "command_or_url", 0))
        client = self.argument(call, "client")
        transport = None
        if target is not None and (client is None or is_none(client)):
            transport = McpTransport.REMOTE if target.startswith(_REMOTE_PREFIXES) else None
        allowed = self.argument(call, "allowed_tools")
        self._mcp(call, transport, None, allowed is not None and not is_none(allowed))

    def _mcp(
        self, call: ast.Call, transport: McpTransport | None, pinned: bool | None, filtered: bool
    ) -> None:
        name = self._binding(call) or f"mcp-server-{call.lineno}"
        fact = ServerFact(name, transport, pinned, call.lineno, filtered)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _client(self, node: ast.expr) -> tuple[McpTransport | None, bool | None]:
        """How a `BasicMCPClient` reaches its server: a url is remote, anything else a command."""
        if not isinstance(node, ast.Call) or self._callee(node.func) != "BasicMCPClient":
            return None, None
        target = self.text_of(self.argument(node, "command_or_url", 0))
        if target is None:
            return None, None
        if target.startswith(_REMOTE_PREFIXES):
            return McpTransport.REMOTE, None
        values = self.argument(node, "args", 1)
        listed: Any = literal(self.deref(values)) if values is not None else None
        return McpTransport.LOCAL_PROCESS, launcher_pins_version(target, listed)

    # Handoffs

    def read_framework(self, calls: list[ast.Call]) -> None:
        placed: set[int] = set()
        for call in calls:
            if self._callee(call.func) == "AgentWorkflow":
                self._workflow(call, placed)
        for agent in self.facts.agents:
            # Names that no workflow of this file gives meaning to.
            if self.handoff_names.get(id(agent)) is not None and id(agent) not in placed:
                agent.gaps.add(DELEGATES)

    def _workflow(self, call: ast.Call, placed: set[int]) -> None:
        node = self.argument(call, "agents", 0)
        elements = self.list_of(node) if node is not None else None
        members = [self.agent_of(element) for element in elements or []]
        if elements is None or None in members:
            # Agents that the file does not name could be any of the file's.
            for agent in self.facts.agents:
                agent.gaps.add(DELEGATES)
        group = [agent for agent in members if agent is not None]
        for agent in group:
            placed.add(id(agent))
            if id(agent) not in self.handoff_names:
                agent.gaps.add(DELEGATES)
        for agent in group:
            names = self.handoff_names.get(id(agent))
            if id(agent) not in self.handoff_names:
                continue
            for target in group:
                if target is agent or (names is not None and target.declared_name not in names):
                    continue
                if target not in agent.delegates:
                    agent.delegates.append(target)
                if target not in agent.handoffs:
                    agent.handoffs.append(target)
