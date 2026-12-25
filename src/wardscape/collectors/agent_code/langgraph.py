"""Read LangChain and LangGraph agents, the graphs that connect them, and their MCP client.

Memory belongs to a graph, not to an agent: a checkpointer or a store given to `create_agent`,
`create_react_agent` or `compile()` is read and written by the agents that the graph runs. Who
shares it is decided when the graph is invoked (the `thread_id` and the namespace of the store),
which this reader does not follow, so its scope stays unknown.
"""

import ast
import re

from wardscape.collectors.agent_code.base import DELEGATES, Resolver, SourceReader, literal
from wardscape.collectors.agent_code.facts import (
    AgentFact,
    Exported,
    MemoryFact,
    ServerFact,
    ToolFact,
)
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolOrigin

_AGENTS = frozenset({"create_agent", "create_react_agent"})
_SUPERVISOR = "create_supervisor"
_SWARM = "create_swarm"
_HAND_BUILT = {
    "StateGraph": "builds a graph by hand with StateGraph",
    "MessageGraph": "builds a graph by hand with MessageGraph",
    "entrypoint": "builds a workflow by hand with entrypoint",
}
_CLIENT = "MultiServerMCPClient"
_MEMORY_SUFFIXES = ("Saver", "Store")
_TRANSPORTS = {
    "stdio": McpTransport.LOCAL_PROCESS,
    "sse": McpTransport.REMOTE,
    "streamable_http": McpTransport.REMOTE,
    "streamable-http": McpTransport.REMOTE,
    "http": McpTransport.REMOTE,
    "websocket": McpTransport.REMOTE,
}
# Methods of a graph builder that return the builder, so that a call can be chained to the graph.
_CHAINED = frozenset(
    {"add_node", "add_edge", "add_conditional_edges", "add_sequence", "set_entry_point"}
)
_PROVIDER_TYPE = re.compile(r"[a-z][a-z0-9_]{1,63}")
_SCOPE = (
    "the thread_id and the namespace of the store are chosen when the graph is invoked, which "
    "decides whose runs share the memory"
)
_NONE = "none"
_UNREAD = "unread"


class LangGraphReader(SourceReader):
    framework = "langgraph"
    roots = frozenset(
        {
            "langgraph",
            "langchain",
            "langchain_core",
            "langgraph_supervisor",
            "langgraph_swarm",
            "langchain_mcp_adapters",
        }
    )
    constructors = _AGENTS

    def __init__(self, tree: ast.Module, file: str, resolve: Resolver | None) -> None:
        super().__init__(tree, file, resolve)
        self.saved: dict[int, MemoryFact] = {}
        # The agents that a graph runs, by the call that builds the graph.
        self.groups: dict[int, list[AgentFact]] = {}
        self.swarms: list[list[AgentFact]] = []
        self.handoff_tools: list[tuple[AgentFact, ast.Call]] = []
        # Graphs that run agents which were not all read.
        self.incomplete: set[int] = set()
        self.defined = {
            node.name: node
            for node in self.tree.body
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        }

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        callee = self._callee(call.func)
        if callee in _AGENTS:
            return ("model", "tools")
        return ("agents",) if callee == _SUPERVISOR else ()

    def configure_agent(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        agent.declared_name = self._name_of(arguments.get("name"))
        middleware = arguments.get("middleware")
        if middleware is not None and self.list_of(middleware) != []:
            # Middleware can add tools and filter the ones given.
            agent.gaps.add("tools")

    def read_framework(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._memory_class(call.func)
            if kind is not None:
                name = self._binding(call) or f"{kind}-{call.lineno}"
                fact = MemoryFact(name, [], None, None, _SCOPE)
                self.saved[id(call)] = fact
                self.facts.memories.append(fact)
        for call in calls:
            callee = self._callee(call.func)
            if callee == _CLIENT:
                self._client(call)
            elif callee in _HAND_BUILT:
                self.facts.notes.append(_HAND_BUILT[callee])
                if callee != "entrypoint":
                    self.groups[id(call)] = []
            elif callee == _SUPERVISOR:
                self._supervisor(call)
            elif callee == _SWARM:
                self._swarm(call)
        for call in calls:
            if isinstance(call.func, ast.Attribute) and call.func.attr == "add_node":
                self._node(call, call.func.value)
        for agent, call in self.handoff_tools:
            self._handoff(agent, call)
        for call, agent in self.agent_calls:
            self._agent_memory(call, agent)
        for call in calls:
            if isinstance(call.func, ast.Attribute) and call.func.attr == "compile":
                self._compile(call, call.func.value)

    # Agents and graphs

    def agent_of(self, node: ast.expr, handoff: bool = False) -> AgentFact | None:
        return super().agent_of(self._compiled(node), handoff)

    def fact_of(self, node: ast.expr) -> Exported | None:
        return super().fact_of(self._compiled(node))

    def _compiled(self, node: ast.expr) -> ast.expr:
        """The graph that `compile()` of a supervisor or a swarm returns stands for the graph."""
        node = self.deref(node)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compile"
        ):
            return self._compiled(node.func.value)
        return node

    def _name_of(self, node: ast.expr | None) -> str | None:
        value = literal(self.deref(node)) if node is not None else None
        return value.strip()[:80] if isinstance(value, str) and value.strip() else None

    def _supervisor(self, call: ast.Call) -> None:
        arguments = self._arguments_of(call)
        name = self._name_of(arguments.get("supervisor_name")) or "supervisor"
        agent = AgentFact(name, call.lineno, self.framework, declared_name=name)
        self.agents[id(call)] = agent
        self.facts.agents.append(agent)
        self._arguments(call, agent)
        members, complete = self._members(arguments.get("agents"))
        if not complete:
            agent.gaps.add(DELEGATES)
        for member in members:
            if member not in agent.delegates:
                agent.delegates.append(member)
        agent.memory_known = True
        self.groups[id(call)] = [agent, *members]
        if not complete:
            self.incomplete.add(id(call))

    def _swarm(self, call: ast.Call) -> None:
        arguments = self._arguments_of(call, ("agents",))
        members, complete = self._members(arguments.get("agents"))
        self.swarms.append(members)
        self.groups[id(call)] = members
        if not complete:
            self.incomplete.add(id(call))

    def _members(self, node: ast.expr | None) -> tuple[list[AgentFact], bool]:
        listed = self.list_of(node) if node is not None else None
        if listed is None:
            return [], False
        members: list[AgentFact] = []
        complete = True
        for element in listed:
            member = self.agent_of(element)
            if member is None:
                complete = False
            elif member not in members:
                members.append(member)
        return members, complete

    def _arguments_of(
        self, call: ast.Call, positional: tuple[str, ...] | None = None
    ) -> dict[str, ast.expr]:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        names = self.positional(call) if positional is None else positional
        for name, value in zip(names, call.args, strict=False):
            if not isinstance(value, ast.Starred):
                arguments.setdefault(name, value)
        return arguments

    def _graph_of(self, node: ast.expr) -> ast.Call | None:
        for _ in range(16):
            node = self.deref(node)
            if isinstance(node, ast.Call):
                if id(node) in self.groups:
                    return node
                if isinstance(node.func, ast.Attribute) and node.func.attr in _CHAINED:
                    node = node.func.value
                    continue
            return None
        return None

    def _node(self, call: ast.Call, receiver: ast.expr) -> None:
        """An agent that a hand-built graph runs as a node is not read as delegation."""
        graph = self._graph_of(receiver)
        if graph is None:
            return
        candidates = [*call.args, *(item.value for item in call.keywords if item.arg == "action")]
        for candidate in candidates:
            agent = self.agent_of(candidate)
            if agent is not None:
                agent.gaps.add(DELEGATES)
                if agent not in self.groups[id(graph)]:
                    self.groups[id(graph)].append(agent)

    def _handoff(self, agent: AgentFact, call: ast.Call) -> None:
        """`create_handoff_tool(agent_name=...)` in the tools of an agent hands over to that agent
        of the swarm, or of the file when the agent is in no swarm."""
        arguments = self._arguments_of(call, ())
        node = arguments.get("agent_name")
        name = literal(self.deref(node)) if node is not None else None
        pool = [a for swarm in self.swarms if agent in swarm for a in swarm]
        if not pool:
            pool = list(self.facts.agents)
        matches = [item for item in pool if isinstance(name, str) and item.declared_name == name]
        unique = list({id(item): item for item in matches}.values())
        if len(unique) != 1:
            agent.gaps.add(DELEGATES)
        elif unique[0] not in agent.delegates:
            agent.delegates.append(unique[0])

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if isinstance(node, ast.Dict):
            name = self._provider_tool(node)
            if name is None:
                return False
            agent.tools.append(self.shared_tool(name, ToolOrigin.PLATFORM))
            return True
        if isinstance(node, ast.Name) and node.id in self.defined:
            function = self.defined[node.id]
            key = f"{function.name}:{function.lineno}"
            agent.tools.append(ToolFact(function.name, ToolOrigin.APPLICATION, key, self.file))
            return True
        if not isinstance(node, ast.Call):
            return False
        if self._callee(node.func) == "create_handoff_tool":
            self.handoff_tools.append((agent, node))
            return True
        name = node.func.id if isinstance(node.func, ast.Name) else None
        if (
            name is not None
            and name in self.other_imports
            and name not in self.local_classes
            and name[:1].isupper()
        ):
            agent.tools.append(self.shared_tool(name, None))
            return True
        return False

    def _provider_tool(self, node: ast.Dict) -> str | None:
        """A tool that the model provider runs, written as a dict with a `type`. Only the type is
        read, and only when it is a plain identifier."""
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and key.value == "type":
                kind = literal(value)
                if isinstance(kind, str) and kind != "function" and _PROVIDER_TYPE.fullmatch(kind):
                    return kind
        return None

    # MCP client

    def _client(self, call: ast.Call) -> None:
        arguments = self._arguments_of(call, ("connections",))
        node = arguments.get("connections")
        if node is None or (isinstance(node, ast.Constant) and node.value is None):
            return
        connections = self.deref(node)
        if not isinstance(connections, ast.Dict):
            self.facts.notes.append(
                "creates a MultiServerMCPClient with servers that are not written out"
            )
            return
        for key, value in zip(connections.keys, connections.values, strict=True):
            name = key.value if isinstance(key, ast.Constant) else None
            if not isinstance(name, str) or not name.strip():
                self.facts.notes.append(
                    "creates a MultiServerMCPClient with servers that are not written out"
                )
                continue
            self.facts.servers.append(self._server_of_connection(name.strip()[:80], value, call))

    def _server_of_connection(self, name: str, node: ast.expr, call: ast.Call) -> ServerFact:
        transport: McpTransport | None = None
        pinned: bool | None = None
        entries = self.deref(node)
        if isinstance(entries, ast.Dict):
            values = {
                key.value: value
                for key, value in zip(entries.keys, entries.values, strict=True)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }
            kind = literal(self.deref(values["transport"])) if "transport" in values else None
            transport = _TRANSPORTS.get(kind) if isinstance(kind, str) else None
            if transport is McpTransport.LOCAL_PROCESS and "command" in values:
                command = literal(self.deref(values["command"]))
                arguments = literal(self.deref(values["args"])) if "args" in values else None
                if isinstance(command, str):
                    pinned = launcher_pins_version(command, arguments)
        return ServerFact(name, transport, pinned, call.lineno)

    # Memory

    def _memory_class(self, func: ast.expr) -> str | None:
        """The class of a checkpointer or a store that a call constructs, directly or by a
        `from_*` method."""
        name = self._callee(func)
        if name is not None and name.endswith(_MEMORY_SUFFIXES):
            return name
        if isinstance(func, ast.Attribute) and func.attr.startswith("from_"):
            owner = self._callee(func.value)
            if owner is not None and owner.endswith(_MEMORY_SUFFIXES):
                return owner
        return None

    def call_fact(self, call: ast.Call) -> MemoryFact | None:
        return self.saved.get(id(call))

    def _memory_of(self, node: ast.expr) -> MemoryFact | str:
        node = self.deref(node)
        if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, bool)):
            return _NONE
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, MemoryFact) else _UNREAD
        if isinstance(node, ast.Call) and id(node) in self.saved:
            return self.saved[id(node)]
        return _UNREAD

    def _agent_memory(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = self._arguments_of(call)
        agent.memory_known = True
        for name in ("checkpointer", "store"):
            if name in arguments:
                self._give(self._memory_of(arguments[name]), [agent])

    def _give(self, memory: MemoryFact | str, served: list[AgentFact]) -> None:
        if isinstance(memory, MemoryFact):
            for agent in served:
                agent.session_linked = True
                if agent not in memory.agents:
                    memory.agents.append(agent)
        elif memory == _UNREAD:
            for agent in served:
                agent.unclear_run = True

    def _compile(self, call: ast.Call, receiver: ast.expr) -> None:
        graph = self._graph_of(receiver)
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        if graph is not None and call.args and not isinstance(call.args[0], ast.Starred):
            arguments.setdefault("checkpointer", call.args[0])
        given = [
            self._memory_of(arguments[name])
            for name in ("checkpointer", "store")
            if name in arguments
        ]
        if any(item != _NONE for item in given) and (graph is None or id(graph) in self.incomplete):
            # Any agent of the project could be the one that this graph gives memory.
            self.facts.unknown_runs.add(self.framework)
        if graph is None:
            return
        for memory in given:
            self._give(memory, self.groups[id(graph)])
