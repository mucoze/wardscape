"""Read Semantic Kernel agents, plugins, MCP plugins and orchestrations.

Checked against semantic-kernel 1.48.0. An agent takes its tools as plugins, either in `plugins=`
or in the `Kernel` that it is given. A plugin is an object of a class whose methods are kernel
functions, so a class of the file is one tool. Agents reach each other through the orchestrations
that the file builds. Chat threads and memory plugins are not read here: the memory gaps of an
agent stay.
"""

import ast
from itertools import pairwise
from typing import Any

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, is_none, literal
from wardscape.collectors.agent_code.facts import AgentFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, ToolEffect, ToolOrigin

_CHAT_AGENT = "ChatCompletionAgent"
# Agents whose tools can also come from a definition that the service holds.
_SERVICE_AGENTS = frozenset(
    {
        "AzureAIAgent",
        "AzureAssistantAgent",
        "OpenAIAssistantAgent",
        "OpenAIResponsesAgent",
        "AzureResponsesAgent",
        "BedrockAgent",
        "CopilotStudioAgent",
    }
)
_SERVERS = {
    "MCPStdioPlugin": McpTransport.LOCAL_PROCESS,
    "MCPSsePlugin": McpTransport.REMOTE,
    "MCPStreamableHttpPlugin": McpTransport.REMOTE,
    "MCPWebsocketPlugin": McpTransport.REMOTE,
}
_HANDOFFS = "OrchestrationHandoffs"
# Orchestrations in which a manager that is not an agent decides who speaks next.
_MANAGED = frozenset({"GroupChatOrchestration", "MagenticOrchestration", "AgentGroupChat"})
_ORCHESTRATIONS = frozenset(
    {"SequentialOrchestration", "ConcurrentOrchestration", "HandoffOrchestration"} | _MANAGED
)
_PLUGIN_ADDS = frozenset({"add_plugin", "add_plugins"})
# Methods of a kernel that give it functions without a plugin that the file states.
_OTHER_ADDS = frozenset({"add_function", "add_functions", "add_plugin_from_openapi"})
_RUNS = frozenset({"get_response", "invoke", "invoke_stream"})
_CODE_EXECUTION = "SessionsPythonTool"


class SemanticKernelReader(SourceReader):
    framework = "semantic_kernel"
    roots = frozenset({"semantic_kernel"})
    submodules = frozenset({"agents", "connectors", "core_plugins", "functions"})
    label_argument = "name"
    imported_tools = False
    servers_in_tools = True
    constructors = frozenset({_CHAT_AGENT} | _SERVICE_AGENTS)

    def __init__(self, *arguments: Any) -> None:
        super().__init__(*arguments)
        self.classes: dict[str, ast.ClassDef] = {}
        # Calls that add plugins to a kernel, by the id of its `Kernel(...)` call, with the method.
        self.kernel_adds: dict[int, list[tuple[str, ast.Call]]] = {}
        self.kernel_other: set[int] = set()

    def _collect_bindings(self) -> None:
        super()._collect_bindings()
        for statement in ast.walk(self.tree):
            if isinstance(statement, ast.ClassDef):
                self.classes[statement.name] = statement

    # Plugins

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        super()._arguments(call, agent)
        if self._callee(call.func) in _SERVICE_AGENTS:
            agent.gaps.add("tools")
        plugins = self.argument(call, "plugins")
        if plugins is not None and not is_none(plugins):
            for element in self._plugins(plugins, agent):
                self._tool(element, agent)
        kernel = self.argument(call, "kernel")
        if kernel is not None and not is_none(kernel):
            self._kernel(kernel, agent)

    def _plugins(self, node: ast.expr, agent: AgentFact) -> list[ast.expr]:
        """The plugins of a list or of a dictionary that is written out."""
        written = self.deref(node)
        if isinstance(written, ast.Dict):
            if any(key is None for key in written.keys):
                agent.gaps.add("tools")
                return []
            return list(written.values)
        return self._elements(node, agent, "tools")

    def _kernel(self, node: ast.expr, agent: AgentFact) -> None:
        kernel = self.deref(node)
        if not (isinstance(kernel, ast.Call) and self._callee(kernel.func) == "Kernel"):
            agent.gaps.add("tools")
            return
        plugins = self.argument(kernel, "plugins")
        if plugins is not None and not is_none(plugins):
            for element in self._plugins(plugins, agent):
                self._tool(element, agent)
        for method, add in self.kernel_adds.get(id(kernel), []):
            many = method == "add_plugins"
            argument = self.argument(add, "plugins" if many else "plugin", 0)
            if argument is None:
                agent.gaps.add("tools")
            elif many:
                for element in self._plugins(argument, agent):
                    self._tool(element, agent)
            else:
                self._tool(argument, agent)
        if id(kernel) in self.kernel_other:
            agent.gaps.add("tools")

    def read_tool(self, node: ast.expr, agent: AgentFact) -> bool:
        if not isinstance(node, ast.Call):
            return False
        kind = self._callee(node.func)
        if kind == "KernelPlugin" or (
            isinstance(node.func, ast.Attribute)
            and self._callee(node.func.value) == "KernelPlugin"
            and node.func.attr in ("from_object", "from_directory", "from_python_file")
        ):
            return self._kernel_plugin(node, agent)
        if kind == _CODE_EXECUTION:
            # The code runs in a session pool of the service; what bounds it is not in the source.
            key = f"{kind}:{self.file}:{node.lineno}:{node.col_offset}"
            tool = self.tools.setdefault(
                key, ToolFact(kind, None, key, "", ToolEffect.CODE_EXECUTION)
            )
            self._append(agent, tool)
            return True
        if isinstance(node.func, ast.Name) and node.func.id in self.classes:
            self._append(agent, self.shared_tool(node.func.id, ToolOrigin.APPLICATION))
            self._runs(self.classes[node.func.id], agent)
            return True
        if kind is not None and kind.endswith("Plugin"):
            # A plugin of the library, such as `TimePlugin`.
            self._append(agent, self.shared_tool(kind, None))
            return True
        name = node.func.id if isinstance(node.func, ast.Name) else None
        if name is not None and name in self.other_imports and name.endswith("Plugin"):
            self._append(agent, self.shared_tool(name, None))
            return True
        return False

    def _kernel_plugin(self, call: ast.Call, agent: AgentFact) -> bool:
        """`KernelPlugin.from_object(...)` wraps an object; other forms are named by the plugin."""
        method = call.func.attr if isinstance(call.func, ast.Attribute) else None
        instance = self.argument(call, "plugin_instance", 1) if method == "from_object" else None
        node = self.deref(instance) if instance is not None else None
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in self.classes
        ):
            return self.read_tool(node, agent)
        name = self.text_of(self.argument(call, "plugin_name" if method else "name", 0))
        if name is None:
            return False
        key = f"{name}:{self.file}:{call.lineno}:{call.col_offset}"
        origin = ToolOrigin.APPLICATION if method in (None, "from_object") else None
        self._append(agent, self.tools.setdefault(key, ToolFact(name, origin, key, self.file)))
        return True

    @staticmethod
    def _append(agent: AgentFact, tool: ToolFact) -> None:
        if tool not in agent.tools:
            agent.tools.append(tool)

    def _runs(self, plugin: ast.ClassDef, agent: AgentFact) -> None:
        """A plugin whose methods run another agent of the file is delegation."""
        for node in ast.walk(plugin):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in _RUNS
                and (target := self.agent_of(node.func.value)) is not None
                and target is not agent
                and target not in agent.delegates
            ):
                agent.delegates.append(target)

    # MCP plugins

    def read_servers(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind in _SERVERS:
                self._mcp(call, kind)
            elif kind == "Kernel":
                self.kernel_adds.setdefault(id(call), [])
            elif isinstance(call.func, ast.Attribute):
                self._kernel_call(call, call.func.attr)

    def _kernel_call(self, call: ast.Call, method: str) -> None:
        if method not in _PLUGIN_ADDS | _OTHER_ADDS or not isinstance(call.func, ast.Attribute):
            return
        receiver = self.deref(call.func.value)
        if not (isinstance(receiver, ast.Call) and self._callee(receiver.func) == "Kernel"):
            return
        if method in _PLUGIN_ADDS:
            self.kernel_adds.setdefault(id(receiver), []).append((method, call))
        else:
            self.kernel_other.add(id(receiver))

    def _mcp(self, call: ast.Call, kind: str) -> None:
        transport = _SERVERS[kind]
        pinned: bool | None = None
        if transport is McpTransport.LOCAL_PROCESS:
            command = self.text_of(self.argument(call, "command", 1))
            values = self.argument(call, "args")
            listed: Any = literal(self.deref(values)) if values is not None else None
            pinned = launcher_pins_version(command, listed) if command else None
        name = self.text_of(self.argument(call, "name", 0))
        name = name or self._binding(call) or f"mcp-server-{call.lineno}"
        # `load_tools=False` gives the agent none of the server's tools; any value means that the
        # tools it sees are not all of them.
        filtered = self.argument(call, "load_tools") is not None
        fact = ServerFact(name, transport, pinned, call.lineno, filtered)
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    # Orchestrations

    def read_framework(self, calls: list[ast.Call]) -> None:
        for call in calls:
            kind = self._callee(call.func)
            if kind in _ORCHESTRATIONS:
                self._orchestration(call, kind)
        self._kernel_of_agents(calls)

    def _kernel_of_agents(self, calls: list[ast.Call]) -> None:
        """Plugins added to the kernel of an agent that is already built are not read."""
        for call in calls:
            func = call.func
            if not (
                isinstance(func, ast.Attribute)
                and func.attr in _PLUGIN_ADDS | _OTHER_ADDS
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "kernel"
            ):
                continue
            target = self.agent_of(func.value.value)
            if target is not None:
                target.gaps.add("tools")

    def _members(self, call: ast.Call, kind: str) -> list[AgentFact] | None:
        node = self.argument(call, "agents" if kind == "AgentGroupChat" else "members", 0)
        elements = self.list_of(node) if node is not None else None
        if elements is None:
            return None
        found = [self.agent_of(element) for element in elements]
        if None in found:
            return None
        return [agent for agent in found if agent is not None]

    def _orchestration(self, call: ast.Call, kind: str) -> None:
        members = self._members(call, kind)
        if kind == "ConcurrentOrchestration":
            # Members run side by side and do not reach each other.
            return
        if members is None:
            # Agents that the file does not name could be any of the file's.
            for agent in self.facts.agents:
                agent.gaps.add(DELEGATES)
            return
        if kind in _MANAGED:
            # A manager that is not an agent picks the speaker, so the members' paths are not read.
            for agent in members:
                agent.gaps.add(DELEGATES)
        elif kind == "SequentialOrchestration":
            for first, second in pairwise(members):
                if second is not first and second not in first.delegates:
                    first.delegates.append(second)
        else:
            self._handoffs(call, members)

    def _handoffs(self, call: ast.Call, members: list[AgentFact]) -> None:
        node = self.argument(call, "handoffs", 1)
        pairs = self._pairs(node, members) if node is not None else None
        if pairs is None:
            for agent in members:
                agent.gaps.add(DELEGATES)
            return
        for source, target in pairs:
            if source is target:
                continue
            if target not in source.delegates:
                source.delegates.append(target)
            if target not in source.handoffs:
                source.handoffs.append(target)

    def _pairs(
        self, node: ast.expr, members: list[AgentFact]
    ) -> list[tuple[AgentFact, AgentFact]] | None:
        """The (source, target) agents of an `OrchestrationHandoffs` or of a dictionary."""
        node = self.deref(node)
        if isinstance(node, ast.Dict):
            return self._dictionary(node, members)
        adds: list[ast.Call] = []
        for _ in range(64):
            if isinstance(node, ast.Call) and self._callee(node.func) == _HANDOFFS:
                break
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("add", "add_many")
            ):
                return None
            adds.append(node)
            node = self.deref(node.func.value)
        else:
            return None
        root = node
        if root.args or root.keywords:
            return None
        adds += self._later_adds(root)
        pairs: list[tuple[AgentFact, AgentFact]] = []
        for add in adds:
            source = self._agent_named(self.argument(add, "source_agent", 0), members)
            attribute = add.func.attr if isinstance(add.func, ast.Attribute) else ""
            if attribute == "add":
                targets = [self._agent_named(self.argument(add, "target_agent", 1), members)]
            else:
                listed = self.argument(add, "target_agents", 1)
                elements = self.list_of(listed) if listed is not None else None
                if elements is None:
                    return None
                targets = [self._agent_named(element, members) for element in elements]
            if source is None or None in targets:
                return None
            pairs += [(source, target) for target in targets if target is not None]
        return pairs

    def _later_adds(self, root: ast.Call) -> list[ast.Call]:
        """Calls of `handoffs.add(...)` on a name that holds the object after it is made."""
        found: list[ast.Call] = []
        for node in ast.walk(self.tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("add", "add_many")
            ):
                continue
            node_root = self._handoffs_root(node)
            if node_root is root and not self._in_chain(node, root):
                found.append(node)
        return found

    def _in_chain(self, add: ast.Call, root: ast.Call) -> bool:
        """Whether a call is part of the chain that starts at the constructor itself."""
        receiver = add.func.value if isinstance(add.func, ast.Attribute) else None
        while isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute):
            receiver = receiver.func.value
        return receiver is root

    def _handoffs_root(self, call: ast.Call) -> ast.Call | None:
        node: ast.expr = call
        for _ in range(64):
            if isinstance(node, ast.Call) and self._callee(node.func) == _HANDOFFS:
                return node
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                return None
            node = self.deref(node.func.value)
        return None

    def _dictionary(
        self, node: ast.Dict, members: list[AgentFact]
    ) -> list[tuple[AgentFact, AgentFact]] | None:
        pairs: list[tuple[AgentFact, AgentFact]] = []
        for key, value in zip(node.keys, node.values, strict=True):
            targets = self.deref(value)
            if key is None or not isinstance(targets, ast.Dict):
                return None
            source = self._agent_named(key, members)
            if source is None:
                return None
            for target_key in targets.keys:
                target = self._agent_named(target_key, members) if target_key else None
                if target is None:
                    return None
                pairs.append((source, target))
        return pairs

    def _agent_named(self, node: ast.expr | None, members: list[AgentFact]) -> AgentFact | None:
        """An agent that an expression names, by the agent itself or by the name it was given."""
        if node is None:
            return None
        agent = self.agent_of(node)
        if agent is not None:
            return agent
        name = self.text_of(node)
        if name is None:
            return None
        matches = [member for member in members if member.declared_name == name]
        return matches[0] if len(matches) == 1 else None

    def configure_agent(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        agent.declared_name = self.text_of(arguments.get("name"))
