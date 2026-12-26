"""Read Microsoft Agent Framework agents, tools, MCP tools and workflow orchestrations.

Checked against agent-framework-core 1.29.0 and agent-framework-orchestrations 1.29.0. An agent
reaches another agent through `as_tool()` or through a workflow that the file builds, so delegation
is read from both. Sessions and history providers are not read here: the memory gaps of an agent
stay.
"""

import ast
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolOrigin

# The methods of a chat client that give an agent a tool that the model service runs.
_HOSTED_TOOLS = {
    "get_web_search_tool": "web_search",
    "get_code_interpreter_tool": "code_interpreter",
    "get_file_search_tool": "file_search",
    "get_image_generation_tool": "image_generation",
    "get_shell_tool": "shell",
}
_HOSTED_MCP = "get_mcp_tool"
_SERVERS = frozenset({"MCPStdioTool", "MCPStreamableHTTPTool", "MCPWebsocketTool"})
# Arguments of an MCP tool that change the names or the number of the tools that an agent sees.
_SERVER_FILTERS = frozenset(
    {"allowed_tools", "tool_name_prefix", "load_tools", "use_progressive_disclosure", "always_load"}
)
_BUILDERS = frozenset(
    {
        "SequentialBuilder",
        "ConcurrentBuilder",
        "GroupChatBuilder",
        "MagenticBuilder",
        "HandoffBuilder",
        "WorkflowBuilder",
    }
)
# The argument of a builder that names the agent which directs the participants.
_DIRECTORS = {"GroupChatBuilder": "orchestrator_agent", "MagenticBuilder": "manager_agent"}
# Methods of `WorkflowBuilder` that route by conditions the reader does not evaluate.
_CONDITIONAL_EDGES = frozenset({"add_switch_case_edge_group", "add_multi_selection_edge_group"})


@dataclass
class _Workflow:
    """A builder and the agents that its constructor and its methods name."""

    kind: str
    call: ast.Call
    members: list[AgentFact] = field(default_factory=list[AgentFact])
    complete: bool = True
    # `add_handoff` of a `HandoffBuilder`; without one, every participant can hand off to all.
    handoffs: bool = False


class AgentFrameworkReader(SourceReader):
    framework = "agent_framework"
    roots = frozenset({"agent_framework", "agent_framework_orchestrations"})
    submodules = frozenset({"orchestrations"})
    fallback_label_argument = "id"
    imported_tools = True
    servers_in_tools = True
    constructors = frozenset({"Agent", "RawAgent"})

    def _callee(self, node: ast.expr) -> str | None:
        # `client.as_agent(...)` makes an `Agent`; `workflow.as_agent()` wraps a workflow, which is
        # not one of the agents of this file.
        if isinstance(node, ast.Attribute) and node.attr == "as_agent":
            built = self.deref(node.value)
            built_by_build = isinstance(built, ast.Call) and (
                isinstance(built.func, ast.Attribute) and built.func.attr == "build"
            )
            return None if built_by_build else "Agent"
        return super()._callee(node)

    def positional(self, call: ast.Call) -> tuple[str, ...]:
        if isinstance(call.func, ast.Attribute) and call.func.attr == "as_agent":
            return ()
        return ("client", "instructions")

    def _collect_bindings(self) -> None:
        super()._collect_bindings()
        # An agent takes a plain function as a tool, so every function of the module is one.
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

    # Tools

    def _elements(self, node: ast.expr | None, agent: AgentFact, gap: str) -> list[ast.expr]:
        # `tools=` also takes one tool that is not in a list.
        if node is not None and gap == "tools" and self.list_of(node) is None:
            single = self.deref(node)
            if self._is_tool(single):
                return [node]
        return super()._elements(node, agent, gap)

    def _is_tool(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.functions or isinstance(self.imported_fact(node.id), ToolFact)
        if not isinstance(node, ast.Call):
            return False
        if id(node) in self.servers or self._hosted(node) is not None:
            return True
        return self._callee(node.func) == "FunctionTool" or (
            isinstance(node.func, ast.Attribute) and node.func.attr == "as_tool"
        )

    @staticmethod
    def _hosted(call: ast.Call) -> str | None:
        if isinstance(call.func, ast.Attribute):
            return _HOSTED_TOOLS.get(call.func.attr)
        return None

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if not isinstance(node, ast.Call):
            return False
        hosted = self._hosted(node)
        if hosted is not None:
            tool = self.shared_tool(hosted, ToolOrigin.PLATFORM)
        elif self._callee(node.func) == "FunctionTool":
            function = self.argument(node, "func")
            found = self.deref(function) if function is not None else None
            tool = self.functions.get(found.id) if isinstance(found, ast.Name) else None
            if tool is None:
                agent.gaps.add("tools")
                return True
        else:
            return False
        if tool not in agent.tools:
            agent.tools.append(tool)
        return True

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        super()._arguments(call, agent)
        tools = self.argument(call, "tools")
        if tools is None or is_none(tools):
            self._default_options(call, agent)
        providers = self.argument(call, "context_providers")
        # A context provider can add tools to every run of the agent.
        if providers is not None and not is_none(providers) and self.list_of(providers) != []:
            agent.gaps.add("tools")

    def _default_options(self, call: ast.Call, agent: AgentFact) -> None:
        """`default_options={"tools": [...]}` gives the tools when `tools=` is absent."""
        node = self.argument(call, "default_options")
        if node is None or is_none(node):
            return
        options = self.deref(node)
        if not isinstance(options, ast.Dict):
            agent.gaps.add("tools")
            return
        for key, value in zip(options.keys, options.values, strict=True):
            if key is None:
                agent.gaps.add("tools")
            elif isinstance(key, ast.Constant) and key.value == "tools":
                for element in self._elements(value, agent, "tools"):
                    self._tool(element, agent)

    # MCP tools

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind in _SERVERS:
                self._server(call, kind)
            elif isinstance(call.func, ast.Attribute) and call.func.attr == _HOSTED_MCP:
                self._server(call, _HOSTED_MCP)

    def _server(self, call: ast.Call, kind: str) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        transport = McpTransport.REMOTE
        pinned: bool | None = None
        if kind == "MCPStdioTool":
            transport = McpTransport.LOCAL_PROCESS
            command = self.text_of(self.argument(call, "command", 1))
            values = arguments.get("args")
            listed: Any = literal(self.deref(values)) if values is not None else None
            pinned = launcher_pins_version(command, listed) if command else None
        name = self.text_of(self.argument(call, "name", 0 if kind != _HOSTED_MCP else None))
        name = name or self._binding(call) or f"mcp-server-{call.lineno}"
        filtered = bool(_SERVER_FILTERS & arguments.keys())
        fact = ServerFact(name, transport, pinned, call.lineno, filtered)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    # Delegation

    def read_framework(self, calls: list[ast.Call]) -> None:
        if "ChatAgent" in self.imported.values():
            # The agent class of the 0.x releases; the 1.x `Agent` takes its place.
            self.facts.notes.append("imports ChatAgent, the agent class of releases before 1.0")
        self._workflows(calls)
        for call in calls:
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr in ("run", "run_stream"):
                if self.argument(call, "tools") is None:
                    continue
                # Tools that a run adds are not part of the agent's own list.
                target = self.agent_of(func.value)
                if target is not None:
                    target.gaps.add("tools")
                elif self._outside(self.deref(func.value)):
                    self.facts.notes.append("runs an agent that is not read with tools of its own")

    def _outside(self, node: ast.expr) -> bool:
        """Whether a receiver is a name that this file takes from elsewhere."""
        if isinstance(node, ast.Name):
            return (
                node.id in self.parameters
                or node.id in self.other_imports
                or node.id in self.foreign
            )
        return False

    def _member(self, node: ast.expr) -> AgentFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Call) and self._callee(node.func) == "AgentExecutor":
            inner = self.argument(node, "agent", 0)
            return self.agent_of(inner) if inner is not None else None
        return self.agent_of(node)

    def _root(self, call: ast.Call) -> ast.Call | None:
        """The builder that a chain of method calls starts from."""
        node: ast.expr = call
        for _ in range(64):
            if isinstance(node, ast.Call) and self._callee(node.func) in _BUILDERS:
                return node
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                return None
            node = self.deref(node.func.value)
        return None

    def _members(self, node: ast.expr | None, workflow: _Workflow) -> list[AgentFact]:
        """The agents of a list that is written out. A list that is not, or an element that is not
        an agent, makes the workflow incomplete."""
        listed: list[ast.expr] | None = None
        if node is not None:
            written = self.deref(node)
            if isinstance(written, ast.List | ast.Tuple):
                listed = list(written.elts)
        if listed is None:
            workflow.complete = False
            return []
        found: list[AgentFact] = []
        for element in listed:
            if isinstance(element, ast.Starred):
                workflow.complete = False
                continue
            member = self._member(element)
            if member is None:
                workflow.complete = False
            elif member not in found:
                found.append(member)
        return found

    def _workflows(self, calls: list[ast.Call]) -> None:
        workflows: dict[int, _Workflow] = {}
        for call in calls:
            kind = self._callee(call.func)
            if kind in _BUILDERS:
                workflow = _Workflow(kind, call)
                workflows[id(call)] = workflow
                if kind != "WorkflowBuilder":
                    self._add(
                        workflow, self._members(self.argument(call, "participants"), workflow)
                    )
                    if any(item.arg is None for item in call.keywords) or any(
                        isinstance(item, ast.Starred) for item in call.args
                    ):
                        workflow.complete = False
                elif (start := self.argument(call, "start_executor")) is not None:
                    self._add(workflow, [m for m in [self._member(start)] if m])
        edges: list[tuple[ast.Call, str, _Workflow | None]] = []
        for call in calls:
            if not isinstance(call.func, ast.Attribute):
                continue
            root = self._root(call)
            if root is not None and root is not call:
                edges.append((call, call.func.attr, workflows[id(root)]))
            elif root is None and call.func.attr in (
                _CONDITIONAL_EDGES | {"add_edge", "add_chain", "add_handoff"}
            ):
                edges.append((call, call.func.attr, None))
        for call, method, workflow in edges:
            self._method(call, method, workflow)
        for workflow in workflows.values():
            self._finish(workflow)

    @staticmethod
    def _add(workflow: _Workflow, members: list[AgentFact]) -> None:
        for member in members:
            if member not in workflow.members:
                workflow.members.append(member)

    def _method(self, call: ast.Call, method: str, workflow: _Workflow | None) -> None:
        sink = workflow or _Workflow("unread", call, complete=False)
        if method == "participants":
            self._add(sink, self._members(self.argument(call, "participants", 0), sink))
        elif method == "add_handoff":
            sink.handoffs = True
            source = self._member(call.args[0]) if call.args else None
            targets = self._members(self.argument(call, "targets", 1), sink)
            self._add(sink, targets)
            if source is None:
                sink.complete = False
            else:
                self._add(sink, [source])
                self._link(source, targets)
        elif method == "add_edge":
            ends = [
                self.argument(call, name, index) for name, index in (("source", 0), ("target", 1))
            ]
            source, target = (self._member(end) if end is not None else None for end in ends)
            self._edge(sink, source, target)
        elif method == "add_chain":
            chain = self._members(self.argument(call, "executors", 0), sink)
            self._add(sink, chain)
            for first, second in pairwise(chain):
                self._link(first, [second])
        elif method == "add_fan_out_edges":
            source = self._member(call.args[0]) if call.args else None
            targets = self._members(self.argument(call, "targets", 1), sink)
            self._add(sink, targets)
            if source is None:
                sink.complete = False
            else:
                self._add(sink, [source])
                self._link(source, targets)
        elif method == "add_fan_in_edges":
            sources = self._members(self.argument(call, "sources", 0), sink)
            target = self._member(call.args[1]) if len(call.args) > 1 else None
            self._add(sink, sources)
            if target is None:
                sink.complete = False
            else:
                self._add(sink, [target])
                for source in sources:
                    self._link(source, [target])
        elif method in _CONDITIONAL_EDGES:
            # The conditions decide which target runs, so the targets are not linked.
            sink.complete = False
            source = self._member(call.args[0]) if call.args else None
            if source is not None:
                self._add(sink, [source])
            self._add(sink, self._members(self.argument(call, "targets", 1), sink))
        if workflow is None:
            for member in sink.members:
                member.gaps.add(DELEGATES)

    def _edge(
        self, workflow: _Workflow, source: AgentFact | None, target: AgentFact | None
    ) -> None:
        self._add(workflow, [m for m in (source, target) if m is not None])
        if source is None or target is None:
            # An executor that is not an agent can run agents of its own between the two ends.
            workflow.complete = False
            return
        self._link(source, [target])

    @staticmethod
    def _link(source: AgentFact, targets: list[AgentFact]) -> None:
        for target in targets:
            if target is not source and target not in source.delegates:
                source.delegates.append(target)

    def _finish(self, workflow: _Workflow) -> None:
        members = workflow.members
        if workflow.kind == "SequentialBuilder":
            for first, second in pairwise(members):
                self._link(first, [second])
        elif workflow.kind == "HandoffBuilder" and not workflow.handoffs:
            for member in members:
                self._link(member, members)
        elif workflow.kind in _DIRECTORS:
            argument = self.argument(workflow.call, _DIRECTORS[workflow.kind])
            director = self._director(argument)
            if director is not None:
                self._add(workflow, [director])
                self._link(director, [m for m in members if m is not director])
            elif argument is not None and not is_none(argument):
                workflow.complete = False
        if not workflow.complete and workflow.kind != "ConcurrentBuilder":
            for member in members:
                member.gaps.add(DELEGATES)

    def _director(self, node: ast.expr | None) -> AgentFact | None:
        if node is None:
            return None
        node = self.deref(node)
        if isinstance(node, ast.Lambda):
            node = node.body
        return self._member(node)
