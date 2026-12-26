"""What every reader shares: imports, name bindings, lists and the relationships of an agent.

The source is parsed to a syntax tree and never imported or run. Only names and the arguments that
state a relationship are read; prompts, instructions, descriptions and every other string stay
unread, because they can hold business content or secrets. What a reader cannot resolve is reported
as a gap on the agent, never as an empty list.
"""

import ast
from collections.abc import Callable
from typing import Any, cast

from wardscape.collectors.agent_code.facts import (
    AgentFact,
    Exported,
    Facts,
    MemoryFact,
    ServerFact,
    ToolFact,
)
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolOrigin

# Gives what another file of the run binds to a module-level name: (module, relative level, name).
Resolver = Callable[[str, int, str], Exported | None]

SERVERS = {
    "MCPServerStdio": McpTransport.LOCAL_PROCESS,
    "MCPServerSse": McpTransport.REMOTE,
    "MCPServerStreamableHttp": McpTransport.REMOTE,
}
TOOL_DECORATORS = frozenset({"function_tool", "tool"})
RELATIONS = (
    "tools",
    "handoffs",
    "mcp_servers",
    "sub_agents",
    "toolsets",
    "capabilities",
    "managed_agents",
)
DELEGATES = "delegates_to"


class SourceReader:
    # What a framework reader sets: its name, its import roots and the argument that names an agent.
    framework = ""
    # Dotted module paths; a module belongs to the framework when it is one of them or inside one.
    roots: frozenset[str] = frozenset()
    # Modules of the framework that code imports by name, such as `from google.adk import agents`.
    submodules: frozenset[str] = frozenset()
    label_argument = "name"
    # A second argument that names an agent when the first is absent.
    fallback_label_argument = ""
    # Whether a name imported from another package is a tool of unknown origin, and whether an MCP
    # server or an agent held in an imported name may sit in the `tools` list.
    imported_tools = False
    servers_in_tools = False
    # The functions or classes whose call creates an agent.
    constructors: frozenset[str] = frozenset({"Agent"})

    def __init__(self, tree: ast.Module, file: str, resolve: Resolver | None) -> None:
        self.tree = tree
        self.file = file
        self.resolve = resolve
        # The name a file gives to an import of the framework, mapped to its original name.
        self.imported: dict[str, str] = {}
        # A name that stands for a whole module of the framework.
        self.modules: set[str] = set()
        self.other_imports: set[str] = set()
        # What another file of the run binds to a name that this file imports.
        self.foreign: dict[str, Exported] = {}
        self.local_classes: set[str] = set()
        self.functions: dict[str, ToolFact] = {}
        self.values: dict[str, ast.expr] = {}
        # How often a name is assigned anywhere in the file, and the names of function parameters.
        self.stores: dict[str, int] = {}
        self.parameters: set[str] = set()
        self.import_names: set[str] = set()
        self.facts = Facts()
        self.agents: dict[int, AgentFact] = {}
        self.agent_calls: list[tuple[ast.Call, AgentFact]] = []
        self.servers: dict[int, ServerFact] = {}
        self.tools: dict[str, ToolFact] = {}
        self._imports()
        self.uses_framework = bool(self.imported or self.modules)
        if self.uses_framework:
            self._foreign_imports()

    def _ours(self, module: str) -> bool:
        return any(module == root or module.startswith(f"{root}.") for root in self.roots)

    def _imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                ours = self._ours(node.module)
                for alias in node.names:
                    local = alias.asname or alias.name
                    if ours:
                        self.imported[local] = alias.name
                        if alias.name in self.submodules:
                            self.modules.add(local)
                    elif self._ours(f"{node.module}.{alias.name}"):
                        # `from google import adk` names a module of the framework.
                        self.modules.add(local)
                    else:
                        self.other_imports.add(local)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if self._ours(alias.name):
                        self.modules.add(local)
                    else:
                        self.other_imports.add(local)

    def _foreign_imports(self) -> None:
        if self.resolve is None:
            return
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.ImportFrom) or (node.module is None and not node.level):
                continue
            if not node.level and node.module and self._ours(node.module):
                continue
            for alias in node.names:
                found = self.resolve(node.module or "", node.level, alias.name)
                if found is not None:
                    self.foreign[alias.asname or alias.name] = found

    def read(self) -> Facts:
        self._collect_bindings()
        calls = sorted(
            (node for node in ast.walk(self.tree) if isinstance(node, ast.Call)),
            key=lambda node: (node.lineno, node.col_offset),
        )
        self.read_servers(calls)
        for call in calls:
            if self._callee(call.func) in self.constructors:
                self._agent(call)
        for call, agent in self.agent_calls:
            self._arguments(call, agent)
        self._mutations()
        self.read_framework(calls)
        self._export()
        return self.facts

    def read_servers(self, calls: list[ast.Call]) -> None:
        """The MCP servers that a file constructs. They are read before the agents that use them."""
        for call in calls:
            kind = self._callee(call.func)
            if kind in SERVERS:
                self._server(call, kind)

    def read_framework(self, calls: list[ast.Call]) -> None:
        """What a framework reads beyond agents, tools, handoffs and servers."""

    def _collect_bindings(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.stores[node.id] = self.stores.get(node.id, 0) + 1
            elif isinstance(node, ast.arg):
                self.parameters.add(node.arg)
            elif isinstance(node, ast.Import | ast.ImportFrom):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.import_names.add(local)
            if isinstance(node, ast.ClassDef):
                self.local_classes.add(node.name)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                if any(
                    self._callee(_decorated(item)) in TOOL_DECORATORS
                    for item in node.decorator_list
                ):
                    self.functions[node.name] = ToolFact(
                        node.name,
                        ToolOrigin.APPLICATION,
                        f"{node.name}:{node.lineno}",
                        self.file,
                    )
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                if isinstance(node.targets[0], ast.Name):
                    self.values[node.targets[0].id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.value is not None:
                    self.values[node.target.id] = node.value
            elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                self.values[node.optional_vars.id] = node.context_expr

    def _export(self) -> None:
        """Offer the module-level names of this file to the files that import them."""
        exports = self.facts.exports
        for name in self.foreign:
            if (fact := self.imported_fact(name)) is not None:
                exports[name] = fact
        for statement in self.tree.body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                if statement.name in self.functions:
                    exports[statement.name] = self.functions[statement.name]
            elif isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                target, value = statement.targets[0], statement.value
                if isinstance(target, ast.Name) and (fact := self.fact_of(value)) is not None:
                    exports[target.id] = fact
            elif (
                isinstance(statement, ast.AnnAssign)
                and isinstance(statement.target, ast.Name)
                and statement.value is not None
                and (fact := self.fact_of(statement.value)) is not None
            ):
                exports[statement.target.id] = fact

    def fact_of(self, node: ast.expr) -> Exported | None:
        node = self.deref(node)
        if isinstance(node, ast.Call):
            return self.agents.get(id(node)) or self.servers.get(id(node)) or self.call_fact(node)
        if isinstance(node, ast.Name):
            return self.imported_fact(node.id) or self.functions.get(node.id)
        return None

    def call_fact(self, call: ast.Call) -> MemoryFact | None:
        """A fact that a framework reader builds from a call, such as a session."""
        return None

    def _callee(self, node: ast.expr) -> str | None:
        """The original name of a framework function or class that a call names."""
        if isinstance(node, ast.Name) and node.id in self.imported:
            return self.imported[node.id]
        if isinstance(node, ast.Attribute):
            # `agents.Agent` or a dotted module such as `agents.extensions.memory.RedisSession`.
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.modules:
                return node.attr
        return None

    def _binding(self, call: ast.Call) -> str | None:
        for name, value in self.values.items():
            if value is call:
                return name
        return None

    def _agent(self, call: ast.Call) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        label = text_of(arguments.get(self.label_argument))
        label = label or text_of(arguments.get(self.fallback_label_argument))
        label = label or self._binding(call) or f"agent-{call.lineno}"
        agent = AgentFact(label, call.lineno, self.framework)
        self.agents[id(call)] = agent
        self.agent_calls.append((call, agent))
        self.facts.agents.append(agent)
        self.configure_agent(arguments, agent)

    def configure_agent(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        """What a framework states in the arguments of an agent beyond the shared ones."""

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        """The names of the leading parameters that a call may pass by position."""
        return ()

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        names = self.positional(call)
        for name, value in zip(names, call.args, strict=False):
            if not isinstance(value, ast.Starred):
                arguments.setdefault(name, value)
        if (
            len(call.args) > len(names)
            or any(isinstance(item, ast.Starred) for item in call.args)
            or any(item.arg is None for item in call.keywords)
        ):
            # Unread positional or unpacked arguments could state any relationship.
            agent.gaps.update({"tools", DELEGATES})
        for element in self._elements(arguments.get("tools"), agent, "tools"):
            self._tool(element, agent)
        for element in self._elements(arguments.get("handoffs"), agent, DELEGATES):
            target = self.agent_of(element, handoff=True)
            if target is None:
                agent.gaps.add(DELEGATES)
            else:
                if target not in agent.delegates:
                    agent.delegates.append(target)
                if target not in agent.handoffs:
                    agent.handoffs.append(target)
        for element in self._elements(arguments.get("mcp_servers"), agent, "tools"):
            server = self._server_of(element)
            if server is None:
                agent.gaps.add("tools")
            else:
                agent.servers.append(server)

    def _elements(self, node: ast.expr | None, agent: AgentFact, gap: str) -> list[ast.expr]:
        """The elements of a list argument. A list that is not written out is a gap."""
        if node is None or (isinstance(node, ast.Constant) and node.value is None):
            return []
        elements = self.list_of(node)
        if elements is None:
            agent.gaps.add(gap)
            return []
        return elements

    def list_of(self, node: ast.expr) -> list[ast.expr] | None:
        node = self.deref(node)
        if isinstance(node, ast.List | ast.Tuple) and not any(
            isinstance(item, ast.Starred) for item in node.elts
        ):
            return list(node.elts)
        return None

    def argument(self, call: ast.Call, name: str, index: int | None = None) -> ast.expr | None:
        for item in call.keywords:
            if item.arg == name:
                return item.value
        if index is not None and not any(isinstance(arg, ast.Starred) for arg in call.args):
            return call.args[index] if index < len(call.args) else None
        return None

    def text_of(self, node: ast.expr | None) -> str | None:
        """A string that the source writes out. It is read to decide, never kept."""
        value = literal(self.deref(node)) if node is not None else None
        return value if isinstance(value, str) else None

    def imported_fact(self, name: str) -> Exported | None:
        """What another file binds to an imported name, unless this file also assigns the name or
        takes it as a parameter: the name then stands for different values in different places."""
        if name in self.parameters or self.stores.get(name):
            return None
        return self.foreign.get(name)

    def deref(self, node: ast.expr) -> ast.expr:
        """The value a name stands for. A name that is assigned twice anywhere in the file, or is a
        parameter somewhere, stands for different values in different places and is not followed."""
        for _ in range(3):
            if (
                isinstance(node, ast.Name)
                and node.id in self.values
                and self.stores.get(node.id) == 1
                and node.id not in self.parameters
                and node.id not in self.import_names
            ):
                node = self.values[node.id]
        return node

    def agent_of(self, node: ast.expr, handoff: bool = False) -> AgentFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, AgentFact) else None
        if isinstance(node, ast.Call):
            if id(node) in self.agents:
                return self.agents[id(node)]
            if handoff and self._callee(node.func) == "handoff" and node.args:
                return self.agent_of(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "as_tool" and not handoff:
                return self.agent_of(node.func.value)
        return None

    def _server_of(self, node: ast.expr) -> ServerFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, ServerFact) else None
        return self.servers.get(id(node)) if isinstance(node, ast.Call) else None

    def _tool(self, element: ast.expr, agent: AgentFact) -> None:
        if isinstance(element, ast.Name) and element.id in self.functions:
            agent.tools.append(self.functions[element.id])
            return
        node = self.deref(element)
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            if isinstance(found, ToolFact):
                agent.tools.append(found)
                return
        if self.servers_in_tools and (server := self._server_of(node)) is not None:
            agent.servers.append(server)
            return
        delegate = self.agent_of(node)
        imported_agent = self.servers_in_tools and isinstance(node, ast.Name)
        if delegate is not None and (isinstance(node, ast.Call) or imported_agent):
            if delegate not in agent.delegates:
                agent.delegates.append(delegate)
            return
        if self.read_tool(node, agent):
            return
        if isinstance(node, ast.Call):
            callee = self._callee(node.func)
            name = node.func.id if isinstance(node.func, ast.Name) else None
            if callee is not None and callee.endswith("Tool") and agent.framework == "openai":
                agent.tools.append(self.shared_tool(callee, ToolOrigin.PLATFORM))
                return
            if name in self.local_classes:
                agent.tools.append(self.shared_tool(name, ToolOrigin.APPLICATION))
                return
            if name is not None and name in self.other_imports and name.endswith("Tool"):
                agent.tools.append(self.shared_tool(name, None))
                return
        if self.imported_tools and (name := self._imported_tool_name(node)) is not None:
            agent.tools.append(self.shared_tool(name, None))
            return
        agent.gaps.add("tools")

    def _imported_tool_name(self, node: ast.expr) -> str | None:
        """The name of a tool that another package provides, as a name or a module of it."""
        if isinstance(node, ast.Attribute):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            return (
                node.attr if isinstance(root, ast.Name) and root.id in self.other_imports else None
            )
        shadowed = isinstance(node, ast.Name) and (
            node.id in self.parameters or bool(self.stores.get(node.id))
        )
        if isinstance(node, ast.Name) and node.id in self.other_imports and not shadowed:
            return node.id
        return None

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        """Whether a framework reader took a tool that the shared rules do not know. It adds the
        tool, or the relationship that the tool stands for, to the agent."""
        return False

    def shared_tool(self, name: str, origin: ToolOrigin | None) -> ToolFact:
        file = self.file if origin is ToolOrigin.APPLICATION else ""
        return self.tools.setdefault(name, ToolFact(name, origin, name, file))

    def _server(self, call: ast.Call, kind: str) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        name = text_of(arguments.get("name")) or self._binding(call) or f"mcp-server-{call.lineno}"
        pinned: bool | None = None
        transport = SERVERS[kind]
        if transport is McpTransport.LOCAL_PROCESS:
            params = literal(self.deref(arguments["params"])) if "params" in arguments else None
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
            if not isinstance(node, ast.Attribute) or node.attr not in RELATIONS:
                continue
            if not isinstance(node.value, ast.Name) or node.value.id not in bound:
                continue
            if node.attr in ("handoffs", "sub_agents", "managed_agents"):
                bound[node.value.id].gaps.add(DELEGATES)
            else:
                bound[node.value.id].gaps.add("tools")


def _decorated(node: ast.expr) -> ast.expr:
    return node.func if isinstance(node, ast.Call) else node


def text_of(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.strip():
        return node.value.strip()[:80]
    return None


def literal(node: ast.expr) -> Any:
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None


def is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def calls_in_functions(tree: ast.Module) -> set[int]:
    """The calls that run inside a function, where a value lives only as long as one call."""
    inside: set[int] = set()
    pending: list[tuple[ast.AST, bool]] = [(tree, False)]
    while pending:
        node, in_function = pending.pop()
        if in_function and isinstance(node, ast.Call):
            inside.add(id(node))
        nested = in_function or isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
        )
        pending.extend((child, nested) for child in ast.iter_child_nodes(node))
    return inside
