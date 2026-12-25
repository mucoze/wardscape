"""Read agents, tools, delegation and memory from the source of the OpenAI Agents SDK and CrewAI.

The source is parsed to a syntax tree and never imported or run. Only names and the arguments that
state a relationship are read; prompts, instructions, descriptions and every other string stay
unread, because they can hold business content or secrets. What the reader cannot resolve is
reported as a gap on the agent, never as an empty list.
"""

import ast
from dataclasses import dataclass, field
from typing import Any, cast

from wardscape.collectors.base import CollectionError
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolOrigin

_FRAMEWORKS = {"agents": "openai", "crewai": "crewai"}
_SERVERS = {
    "MCPServerStdio": McpTransport.LOCAL_PROCESS,
    "MCPServerSse": McpTransport.REMOTE,
    "MCPServerStreamableHttp": McpTransport.REMOTE,
}
_TOOL_DECORATORS = frozenset({"function_tool", "tool"})
_RELATIONS = ("tools", "handoffs", "mcp_servers")
_DELEGATES = "delegates_to"


@dataclass(eq=False)
class ToolFact:
    name: str
    origin: ToolOrigin | None
    # Tools of one project share a node when they have the same key.
    key: str


@dataclass(eq=False)
class ServerFact:
    name: str
    transport: McpTransport | None
    version_pinned: bool | None
    line: int
    # Whether the server is given a `tool_filter`, so the agent may see only some of its tools.
    filtered: bool = False


@dataclass(eq=False)
class AgentFact:
    name: str
    line: int
    framework: str
    tools: list[ToolFact] = field(default_factory=list[ToolFact])
    servers: list[ServerFact] = field(default_factory=list[ServerFact])
    delegates: list["AgentFact"] = field(default_factory=list["AgentFact"])
    # Fields of the agent that the reader could not state, such as "tools" or "delegates_to".
    gaps: set[str] = field(default_factory=set[str])
    allows_delegation: bool | None = False
    # Whether the agent belongs to a crew whose members and process were all read.
    in_known_crew: bool = False
    # Whether the reader could state the memory of the agent, including that it has none.
    memory_known: bool = False


@dataclass(eq=False)
class MemoryFact:
    name: str
    agents: list[AgentFact]


@dataclass
class Facts:
    agents: list[AgentFact] = field(default_factory=list[AgentFact])
    servers: list[ServerFact] = field(default_factory=list[ServerFact])
    memories: list[MemoryFact] = field(default_factory=list[MemoryFact])


def read_source(content: bytes) -> Facts | None:
    """The facts of one Python file, or None if it uses neither framework."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise CollectionError("the file is not valid Python source") from error
    reader = _Reader(tree)
    return reader.read() if reader.frameworks else None


class _Reader:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        # The name a file gives to an import of a framework, mapped to (framework, original name).
        self.imported: dict[str, tuple[str, str]] = {}
        # A name that stands for a whole module, mapped to the framework.
        self.modules: dict[str, str] = {}
        self.other_imports: set[str] = set()
        self.local_classes: set[str] = set()
        self.functions: dict[str, ToolFact] = {}
        self.values: dict[str, ast.expr] = {}
        self.facts = Facts()
        self.agents: dict[int, AgentFact] = {}
        self.agent_calls: list[tuple[ast.Call, AgentFact]] = []
        self.servers: dict[int, ServerFact] = {}
        self.tools: dict[str, ToolFact] = {}
        self._imports()
        self.frameworks = {framework for framework, _ in self.imported.values()} | set(
            self.modules.values()
        )

    def _imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                framework = _FRAMEWORKS.get(node.module.split(".")[0])
                for alias in node.names:
                    local = alias.asname or alias.name
                    if framework:
                        self.imported[local] = (framework, alias.name)
                    else:
                        self.other_imports.add(local)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    framework = _FRAMEWORKS.get(alias.name.split(".")[0])
                    local = alias.asname or alias.name.split(".")[0]
                    if framework:
                        self.modules[local] = framework
                    else:
                        self.other_imports.add(local)

    def read(self) -> Facts:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef):
                self.local_classes.add(node.name)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                if any(
                    self._callee(_decorated(item)) in _TOOL_DECORATORS
                    for item in node.decorator_list
                ):
                    self.functions[node.name] = ToolFact(
                        node.name, ToolOrigin.APPLICATION, f"{node.name}:{node.lineno}"
                    )
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                if isinstance(node.targets[0], ast.Name):
                    self.values[node.targets[0].id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.value is not None:
                    self.values[node.target.id] = node.value
            elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                self.values[node.optional_vars.id] = node.context_expr
        calls = sorted(
            (node for node in ast.walk(self.tree) if isinstance(node, ast.Call)),
            key=lambda node: (node.lineno, node.col_offset),
        )
        for call in calls:
            kind = self._callee(call.func)
            if kind in _SERVERS:
                self._server(call, kind)
        for call in calls:
            if self._callee(call.func) == "Agent":
                self._agent(call)
        for call, agent in self.agent_calls:
            self._arguments(call, agent)
        self._mutations()
        for call in calls:
            if self._callee(call.func) == "Crew":
                self._crew(call)
        for agent in self.facts.agents:
            unproven = agent.allows_delegation is None or not agent.in_known_crew
            if agent.framework == "crewai" and agent.allows_delegation is not False and unproven:
                agent.gaps.add(_DELEGATES)
        return self.facts

    def _callee(self, node: ast.expr) -> str | None:
        """The original name of a framework function or class that a call names."""
        if isinstance(node, ast.Name) and node.id in self.imported:
            return self.imported[node.id][1]
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in self.modules
        ):
            return node.attr
        return None

    def _framework(self, node: ast.expr) -> str | None:
        if isinstance(node, ast.Name) and node.id in self.imported:
            return self.imported[node.id][0]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return self.modules.get(node.value.id)
        return None

    def _binding(self, call: ast.Call) -> str | None:
        for name, value in self.values.items():
            if value is call:
                return name
        return None

    def _agent(self, call: ast.Call) -> None:
        framework = self._framework(call.func) or "openai"
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        label = _text(arguments.get("role" if framework == "crewai" else "name"))
        label = label or self._binding(call) or f"agent-{call.lineno}"
        agent = AgentFact(label, call.lineno, framework)
        self.agents[id(call)] = agent
        self.agent_calls.append((call, agent))
        self.facts.agents.append(agent)
        if framework == "crewai":
            delegation = arguments.get("allow_delegation")
            if delegation is not None:
                agent.allows_delegation = (
                    delegation.value
                    if isinstance(delegation, ast.Constant) and isinstance(delegation.value, bool)
                    else None
                )

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        if call.args or any(item.arg is None for item in call.keywords):
            # Positional or unpacked arguments could state any relationship.
            agent.gaps.update({"tools", _DELEGATES})
        for element in self._elements(arguments.get("tools"), agent, "tools"):
            self._tool(element, agent)
        for element in self._elements(arguments.get("handoffs"), agent, _DELEGATES):
            target = self._agent_of(element, handoff=True)
            if target is None:
                agent.gaps.add(_DELEGATES)
            elif target not in agent.delegates:
                agent.delegates.append(target)
        for element in self._elements(arguments.get("mcp_servers"), agent, "tools"):
            server = self._server_of(element)
            if server is None:
                agent.gaps.add("tools")
            else:
                agent.servers.append(server)

    def _elements(self, node: ast.expr | None, agent: AgentFact, gap: str) -> list[ast.expr]:
        """The elements of a list argument. A list that is not written out is a gap."""
        if node is None:
            return []
        elements = self._list(node)
        if elements is None:
            agent.gaps.add(gap)
            return []
        return elements

    def _list(self, node: ast.expr) -> list[ast.expr] | None:
        node = self._deref(node)
        if isinstance(node, ast.List | ast.Tuple) and not any(
            isinstance(item, ast.Starred) for item in node.elts
        ):
            return list(node.elts)
        return None

    def _deref(self, node: ast.expr) -> ast.expr:
        for _ in range(3):
            if isinstance(node, ast.Name) and node.id in self.values:
                node = self.values[node.id]
        return node

    def _agent_of(self, node: ast.expr, handoff: bool = False) -> AgentFact | None:
        node = self._deref(node)
        if isinstance(node, ast.Call):
            if id(node) in self.agents:
                return self.agents[id(node)]
            if handoff and self._callee(node.func) == "handoff" and node.args:
                return self._agent_of(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "as_tool" and not handoff:
                return self._agent_of(node.func.value)
        return None

    def _server_of(self, node: ast.expr) -> ServerFact | None:
        node = self._deref(node)
        return self.servers.get(id(node)) if isinstance(node, ast.Call) else None

    def _tool(self, element: ast.expr, agent: AgentFact) -> None:
        if isinstance(element, ast.Name) and element.id in self.functions:
            agent.tools.append(self.functions[element.id])
            return
        node = self._deref(element)
        delegate = self._agent_of(node)
        if delegate is not None and isinstance(node, ast.Call):
            if delegate not in agent.delegates:
                agent.delegates.append(delegate)
            return
        if isinstance(node, ast.Call):
            callee = self._callee(node.func)
            name = node.func.id if isinstance(node.func, ast.Name) else None
            if callee is not None and callee.endswith("Tool") and agent.framework == "openai":
                agent.tools.append(self._shared_tool(callee, ToolOrigin.PLATFORM))
                return
            if name in self.local_classes:
                agent.tools.append(self._shared_tool(name, ToolOrigin.APPLICATION))
                return
            if name is not None and name in self.other_imports and name.endswith("Tool"):
                agent.tools.append(self._shared_tool(name, None))
                return
        agent.gaps.add("tools")

    def _shared_tool(self, name: str, origin: ToolOrigin | None) -> ToolFact:
        return self.tools.setdefault(name, ToolFact(name, origin, name))

    def _server(self, call: ast.Call, kind: str) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        name = _text(arguments.get("name")) or self._binding(call) or f"mcp-server-{call.lineno}"
        pinned: bool | None = None
        transport = _SERVERS[kind]
        if transport is McpTransport.LOCAL_PROCESS:
            params = _literal(self._deref(arguments["params"])) if "params" in arguments else None
            if isinstance(params, dict):
                values = cast(dict[str, Any], params)
                command = values.get("command")
                if isinstance(command, str):
                    pinned = launcher_pins_version(command, values.get("args"))
        fact = ServerFact(name, transport, pinned, call.lineno, "tool_filter" in arguments)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _mutations(self) -> None:
        """A relationship changed after the agent's creation is not read."""
        bound = {
            name: self.agents[id(value)]
            for name, value in self.values.items()
            if isinstance(value, ast.Call) and id(value) in self.agents
        }
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Attribute) or node.attr not in _RELATIONS:
                continue
            if not isinstance(node.value, ast.Name) or node.value.id not in bound:
                continue
            if node.attr == "handoffs":
                bound[node.value.id].gaps.add(_DELEGATES)
            else:
                bound[node.value.id].gaps.add("tools")

    def _crew(self, call: ast.Call) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        listed = self._list(arguments["agents"]) if "agents" in arguments else None
        members: list[AgentFact] = []
        complete = listed is not None and not call.args
        for element in listed or []:
            member = self._agent_of(element)
            if member is None:
                complete = False
            else:
                members.append(member)
        process = arguments.get("process")
        sequential = process is None or (
            isinstance(process, ast.Attribute) and process.attr == "sequential"
        )
        if not sequential or "manager_agent" in arguments or "manager_llm" in arguments:
            complete = False
        memory = arguments.get("memory")
        has_memory = isinstance(memory, ast.Constant) and memory.value is True
        memory_known = memory is None or (
            isinstance(memory, ast.Constant) and isinstance(memory.value, bool)
        )
        for member in members:
            member.memory_known = memory_known
            if not complete:
                member.gaps.add(_DELEGATES)
                continue
            member.in_known_crew = True
            if member.allows_delegation:
                for other in members:
                    if other is not member and other not in member.delegates:
                        member.delegates.append(other)
        if has_memory:
            name = self._binding(call) or f"crew-{call.lineno}"
            self.facts.memories.append(MemoryFact(name, members))


def _decorated(node: ast.expr) -> ast.expr:
    return node.func if isinstance(node, ast.Call) else node


def _text(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.strip():
        return node.value.strip()[:80]
    return None


def _literal(node: ast.expr) -> Any:
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
