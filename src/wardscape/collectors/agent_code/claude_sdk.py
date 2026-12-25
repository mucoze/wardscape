"""Read Claude Agent SDK options as agents, with their tools, servers, subagents and conversation.

One `ClaudeAgentOptions(...)` call is one agent, named by the variable it is bound to. The names of
tools, servers and subagents are kept; prompts, ids, URLs, commands and paths are read to decide
and never kept. The names and arguments were checked against claude-agent-sdk 0.2.205.
"""

import ast
import re

from wardscape.collectors.agent_code.base import DELEGATES, SourceReader, literal, text_of
from wardscape.collectors.agent_code.facts import AgentFact, MemoryFact, ServerFact, ToolFact
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.model.nodes import McpTransport, MemoryScope, ToolOrigin

# Arguments that decide what an agent can use, who it delegates to or which conversation it has.
_FIELDS = frozenset(
    {
        "tools",
        "allowed_tools",
        "mcp_servers",
        "mcpServers",
        "agents",
        "resume",
        "session_id",
        "continue_conversation",
    }
)
_TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_\-]{0,63}")
_SERVER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-]{0,63}")


class ClaudeSDKReader(SourceReader):
    framework = "claude"
    roots = frozenset({"claude_agent_sdk"})
    label_argument = ""
    constructors = frozenset({"ClaudeAgentOptions"})

    def _arguments(self, call: ast.Call, agent: AgentFact) -> None:
        """Arguments are read in `read_framework`, once the servers of the file exist."""

    def _mutations(self) -> None:
        """Assignments to the options are read at the end of `read_framework`."""

    def read_framework(self, calls: list[ast.Call]) -> None:
        self._name_tools()
        for call in calls:
            if self._callee(call.func) == "create_sdk_mcp_server":
                self._sdk_server(call)
        for call, agent in self.agent_calls:
            self._options(call, agent)
        self._assigned()

    # Servers

    def _name_tools(self) -> None:
        """A tool is named by the first argument of its decorator, not by its function."""
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            fact = self.functions.get(node.name)
            for decorator in node.decorator_list:
                if fact is None or not isinstance(decorator, ast.Call):
                    continue
                if self._callee(decorator.func) != "tool":
                    continue
                first = decorator.args[0] if decorator.args else None
                named = text_of(first) or text_of(
                    next((k.value for k in decorator.keywords if k.arg == "name"), None)
                )
                if named:
                    fact.name = named

    def _sdk_server(self, call: ast.Call) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        positional = not any(isinstance(arg, ast.Starred) for arg in call.args)
        name_node = arguments.get("name") or (call.args[0] if call.args and positional else None)
        name = text_of(self.deref(name_node)) if name_node else None
        name = name or self._binding(call) or f"mcp-server-{call.lineno}"
        tools_node = arguments.get("tools") or (
            call.args[2] if len(call.args) > 2 and positional else None
        )
        provides: list[ToolFact] | None = []
        if not positional or any(item.arg is None for item in call.keywords):
            provides = None
        elif tools_node is not None:
            elements = self.list_of(tools_node)
            provides = None if elements is None else self._provided(elements)
        fact = ServerFact(
            name,
            McpTransport.IN_PROCESS,
            None,
            call.lineno,
            origin=ToolOrigin.APPLICATION,
            provides=provides,
        )
        self.servers[id(call)] = fact
        self.facts.servers.append(fact)

    def _provided(self, elements: list[ast.expr]) -> list[ToolFact] | None:
        """The tools of a server, or None where one of them is not a function of this project."""
        tools: list[ToolFact] = []
        for element in elements:
            if not isinstance(element, ast.Name):
                return None
            found = self.functions.get(element.id) or self.imported_fact(element.id)
            if not isinstance(found, ToolFact) or found.origin is not ToolOrigin.APPLICATION:
                return None
            if found not in tools:
                tools.append(found)
        return tools

    def _server_of_config(self, key: str, node: ast.expr) -> ServerFact | None:
        node = self.deref(node)
        if isinstance(node, ast.Call):
            return self.servers.get(id(node))
        if isinstance(node, ast.Name):
            found = self.imported_fact(node.id)
            return found if isinstance(found, ServerFact) else None
        if not isinstance(node, ast.Dict):
            return None
        items = _items(node)
        line = node.lineno
        if items is None:
            return self._added(ServerFact(key, None, None, line))
        kind = text_of(self.deref(items["type"])) if "type" in items else None
        if "type" in items and kind is None:
            return self._added(ServerFact(key, None, None, line))
        if kind == "sdk":
            instance = items.get("instance")
            return self._server_of_config(key, instance) if instance is not None else None
        if kind in (None, "stdio") and "command" in items:
            command = literal(self.deref(items["command"]))
            arguments: object = literal(self.deref(items["args"])) if "args" in items else []
            pinned = launcher_pins_version(command, arguments) if isinstance(command, str) else None
            return self._added(ServerFact(key, McpTransport.LOCAL_PROCESS, pinned, line))
        if kind in ("sse", "http"):
            return self._added(ServerFact(key, McpTransport.REMOTE, None, line))
        return self._added(ServerFact(key, None, None, line))

    def _added(self, fact: ServerFact) -> ServerFact:
        self.facts.servers.append(fact)
        return fact

    # Options

    def _options(self, call: ast.Call, agent: AgentFact) -> None:
        arguments = {item.arg: item.value for item in call.keywords if item.arg}
        if call.args or any(item.arg is None for item in call.keywords):
            # Positional or unpacked arguments could state any of the fields.
            agent.gaps.update({"tools", DELEGATES})
            agent.unclear_run = True
        keys = self._servers(arguments.get("mcp_servers"), agent)
        self._tools(arguments, agent, keys)
        self._subagents(arguments.get("agents"), agent, keys)
        self._memory(arguments, agent)

    def _servers(self, node: ast.expr | None, agent: AgentFact) -> dict[str, ServerFact]:
        """Attach the servers of a literal `mcp_servers` dict, by the key that names their tools."""
        keys: dict[str, ServerFact] = {}
        if node is None:
            return keys
        node = self.deref(node)
        if not isinstance(node, ast.Dict) or any(key is None for key in node.keys):
            agent.gaps.add("tools")
            return keys
        for key_node, value in zip(node.keys, node.values, strict=True):
            key = text_of(key_node)
            server = (
                self._server_of_config(key, value) if key and _SERVER_NAME.fullmatch(key) else None
            )
            if key is None or server is None:
                agent.gaps.add("tools")
                continue
            keys[key] = server
            if server not in agent.servers:
                agent.servers.append(server)
        return keys

    def _tools(
        self, arguments: dict[str, ast.expr], agent: AgentFact, keys: dict[str, ServerFact]
    ) -> None:
        """Tools of `tools` and `allowed_tools`. Without a literal `tools` list the agent has the
        default set of tools, which is not read."""
        listed = self.list_of(arguments["tools"]) if "tools" in arguments else None
        if listed is None:
            agent.gaps.add("tools")
        for field in ("tools", "allowed_tools"):
            if field not in arguments:
                continue
            elements = self.list_of(arguments[field])
            if elements is None:
                agent.gaps.add("tools")
                continue
            for element in elements:
                text = text_of(self.deref(element))
                if text is None:
                    agent.gaps.add("tools")
                else:
                    self._named(text, agent, keys)

    def _named(self, text: str, agent: AgentFact, keys: dict[str, ServerFact]) -> None:
        # A permission rule such as `Bash(git status:*)` names a tool; what is in the parentheses
        # can hold a command or a path and is dropped.
        name = text.split("(", 1)[0].strip()
        if name.startswith("mcp__"):
            server = name.split("__")[1]
            if not _SERVER_NAME.fullmatch(server):
                agent.gaps.add("tools")
            elif server in keys:
                if keys[server] not in agent.servers:
                    agent.servers.append(keys[server])
            else:
                agent.server_names.add(server)
            return
        if not _TOOL_NAME.fullmatch(name):
            agent.gaps.add("tools")
            return
        tool = self.shared_tool(name, ToolOrigin.PLATFORM)
        if tool not in agent.tools:
            agent.tools.append(tool)

    def _subagents(
        self, node: ast.expr | None, agent: AgentFact, keys: dict[str, ServerFact]
    ) -> None:
        if node is None:
            return
        node = self.deref(node)
        if not isinstance(node, ast.Dict) or any(key is None for key in node.keys):
            agent.gaps.add(DELEGATES)
            return
        for key_node, value in zip(node.keys, node.values, strict=True):
            name = text_of(key_node) or f"subagent-{value.lineno}"
            subagent = self._definition(name, value, keys)
            if subagent is None:
                agent.gaps.add(DELEGATES)
            elif subagent not in agent.delegates:
                agent.delegates.append(subagent)

    def _definition(
        self, name: str, node: ast.expr, keys: dict[str, ServerFact]
    ) -> AgentFact | None:
        node = self.deref(node)
        if not isinstance(node, ast.Call) or self._callee(node.func) != "AgentDefinition":
            return None
        if id(node) in self.agents:
            return self.agents[id(node)]
        subagent = AgentFact(name, node.lineno, self.framework)
        self.agents[id(node)] = subagent
        self.facts.agents.append(subagent)
        arguments = {item.arg: item.value for item in node.keywords if item.arg}
        if node.args or any(item.arg is None for item in node.keywords):
            subagent.gaps.add("tools")
            subagent.unclear_run = True
        # A subagent without a tool list inherits the tools of its parent.
        listed = self.list_of(arguments["tools"]) if "tools" in arguments else None
        if listed is None:
            subagent.gaps.add("tools")
        for element in listed or []:
            text = text_of(self.deref(element))
            if text is None:
                subagent.gaps.add("tools")
            else:
                self._named(text, subagent, keys)
        if "mcpServers" in arguments:
            servers = self.list_of(arguments["mcpServers"])
            for element in servers if servers is not None else []:
                text = text_of(self.deref(element))
                if text is not None and text in keys:
                    subagent.servers.append(keys[text])
                elif text is not None and _SERVER_NAME.fullmatch(text):
                    subagent.server_names.add(text)
                else:
                    subagent.gaps.add("tools")
            if servers is None:
                subagent.gaps.add("tools")
        return subagent

    def _memory(self, arguments: dict[str, ast.expr], agent: AgentFact) -> None:
        """`resume`, `session_id` and `continue_conversation` give the agent a stored conversation
        that it reads and writes. It is shared where the source names the conversation."""
        resume = arguments.get("resume")
        session = arguments.get("session_id")
        continued = arguments.get("continue_conversation")
        ids = [node for node in (resume, session) if node is not None and not _is(node, None)]
        keeps = bool(ids) or (continued is not None and not _is(continued, None, False))
        if not keeps:
            return
        named = any(bool(text_of(self.deref(node))) for node in ids)
        scope = (
            MemoryScope.SHARED
            if named or (continued is not None and _is(self.deref(continued), True))
            else None
        )
        self.facts.memories.append(MemoryFact(f"{agent.name}-conversation", [agent], scope, None))
        agent.session_linked = True

    def _assigned(self) -> None:
        """A field set after the options are made is not read."""
        bound = {
            name: self.agents[id(value)]
            for name, value in self.values.items()
            if isinstance(value, ast.Call) and id(value) in self.agents
        }
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, ast.Store):
                continue
            if node.attr in _FIELDS and isinstance(node.value, ast.Name) and node.value.id in bound:
                agent = bound[node.value.id]
                agent.gaps.update({"tools", DELEGATES})
                agent.unclear_run = True


def _items(node: ast.Dict) -> dict[str, ast.expr] | None:
    items: dict[str, ast.expr] = {}
    for key, value in zip(node.keys, node.values, strict=True):
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            return None
        items[key.value] = value
    return items


def _is(node: ast.expr, *values: object) -> bool:
    return isinstance(node, ast.Constant) and any(node.value is value for value in values)
