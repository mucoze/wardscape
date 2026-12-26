"""Tests for reading Semantic Kernel in `collect project`.

Intent: the task that adds the Semantic Kernel reader of docs/specs/agent-framework-readers.md
(part 10). The class and argument names were checked against semantic-kernel 1.48.0.
"""

import textwrap
from pathlib import Path

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    Agent,
    McpServer,
    McpTransport,
    Tool,
    ToolEffect,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-7c3a"
IMPORTS = """
from semantic_kernel import Kernel
from semantic_kernel.agents import (
    AgentGroupChat, ChatCompletionAgent, ConcurrentOrchestration, GroupChatOrchestration,
    HandoffOrchestration, OpenAIAssistantAgent, OrchestrationHandoffs, SequentialOrchestration,
)
from semantic_kernel.connectors.mcp import MCPSsePlugin, MCPStdioPlugin, MCPStreamableHttpPlugin
from semantic_kernel.core_plugins import SessionsPythonTool, TimePlugin
from semantic_kernel.functions import KernelPlugin, kernel_function
from other_package import WeatherPlugin


class OrderPlugin:
    @kernel_function(description="Looks up an order.")
    def lookup(self, order: str) -> str:
        return order
"""


def collect(directory: Path, source: str, imports: str = IMPORTS) -> Snapshot:
    (directory / "app.py").write_text(imports + textwrap.dedent(source))
    return ProjectCollector([directory]).collect()


def short(node_id: str) -> str:
    return node_id.split("/", 2)[2]


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(short(e.source), short(e.target)) for e in snapshot.edges if e.kind is kind}


def gaps(snapshot: Snapshot) -> set[str]:
    return {short(gap.scope) for gap in snapshot.gaps if gap.scope.count("/") >= 2}


def agents(snapshot: Snapshot) -> set[str]:
    return {node.name for node in snapshot.nodes if isinstance(node, Agent)}


def tools(snapshot: Snapshot) -> dict[str, Tool]:
    return {node.name: node for node in snapshot.nodes if isinstance(node, Tool)}


def servers(snapshot: Snapshot) -> dict[str, McpServer]:
    return {node.name: node for node in snapshot.nodes if isinstance(node, McpServer)}


def test_a_file_of_semantic_kernel_gives_no_frameworks_gap_and_keeps_the_memory_gaps(
    tmp_path: Path,
) -> None:
    snapshot = collect(
        tmp_path, f"helper = ChatCompletionAgent(name='Helper', instructions='{CANARY}')\n"
    )
    assert agents(snapshot) == {"Helper"}
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]
    assert {"Helper.reads_memory", "Helper.writes_memory", "Helper.knowledge"} <= gaps(snapshot)
    assert CANARY not in snapshot.model_dump_json()


def test_a_plugin_class_of_the_file_is_one_application_tool_and_a_library_plugin_is_unknown(
    tmp_path: Path,
) -> None:
    source = """
    plugin = OrderPlugin()
    a = ChatCompletionAgent(name="A", plugins=[plugin, TimePlugin(), WeatherPlugin()])
    b = ChatCompletionAgent(name="B", plugins={"orders": OrderPlugin()})
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {
        ("A", "OrderPlugin"),
        ("A", "TimePlugin"),
        ("A", "WeatherPlugin"),
        ("B", "OrderPlugin"),
    }
    found = tools(snapshot)
    assert found["OrderPlugin"].origin is ToolOrigin.APPLICATION
    assert found["TimePlugin"].origin is None and found["WeatherPlugin"].origin is None
    assert not {"A.tools", "B.tools"} & gaps(snapshot)


def test_kernel_plugin_wrappers_are_tools_and_a_plugin_that_cannot_be_read_is_a_gap(
    tmp_path: Path,
) -> None:
    source = """
    a = ChatCompletionAgent(
        name="A",
        plugins=[KernelPlugin.from_object(plugin_name="orders", plugin_instance=OrderPlugin())],
    )
    b = ChatCompletionAgent(name="B", plugins=[KernelPlugin.from_directory("x", "plugins")])
    c = ChatCompletionAgent(name="C", plugins=[make_plugin()])
    d = ChatCompletionAgent(name="D", plugins=build_plugins())
    """
    snapshot = collect(tmp_path, source)
    assert ("A", "OrderPlugin") in edges(snapshot, EdgeKind.CAN_INVOKE)
    assert "A.tools" not in gaps(snapshot) and "B.tools" not in gaps(snapshot)
    assert {"C.tools", "D.tools"} <= gaps(snapshot)


def test_plugins_of_a_kernel_are_the_tools_of_an_agent_and_a_kernel_that_is_unknown_is_a_gap(
    tmp_path: Path,
) -> None:
    source = """
    kernel = Kernel(plugins=[TimePlugin()])
    kernel.add_plugin(OrderPlugin(), plugin_name="orders")
    kernel.add_plugins([WeatherPlugin()])
    a = ChatCompletionAgent(name="A", kernel=kernel)
    b = ChatCompletionAgent(name="B", kernel=get_kernel())
    wide = Kernel()
    wide.add_function("p", some_function)
    c = ChatCompletionAgent(name="C", kernel=wide)
    d = ChatCompletionAgent(name="D")
    d.kernel.add_plugin(OrderPlugin())
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {
        ("A", "TimePlugin"),
        ("A", "OrderPlugin"),
        ("A", "WeatherPlugin"),
    }
    assert not {"A.tools"} & gaps(snapshot)
    assert {"B.tools", "C.tools", "D.tools"} <= gaps(snapshot)


def test_an_agent_that_the_service_defines_keeps_a_tools_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path, "a = OpenAIAssistantAgent(client=object(), definition=object(), name='A')\n"
    )
    assert agents(snapshot) == {"A"}
    assert "A.tools" in gaps(snapshot)


def test_the_session_python_tool_runs_code_whose_boundary_the_source_does_not_state(
    tmp_path: Path,
) -> None:
    source = """
    coder = ChatCompletionAgent(name="coder", plugins=[SessionsPythonTool(auth_callback=None)])
    """
    snapshot = collect(tmp_path, source)
    runner = tools(snapshot)["SessionsPythonTool"]
    assert runner.effect is ToolEffect.CODE_EXECUTION
    assert runner.file_access is None and runner.network_access is None
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("coder", "SessionsPythonTool")}


def test_mcp_plugins_are_servers_by_their_launcher_and_a_load_tools_argument_is_kept(
    tmp_path: Path,
) -> None:
    source = f"""
    pinned = MCPStdioPlugin(
        name="audit", command="npx", args=["-y", "@acme/audit@2.0.1", "{CANARY}"]
    )
    loose = MCPStdioPlugin(
        name="loose", command="npx", args=["-y", "@acme/audit"], load_tools=False
    )
    remote = MCPSsePlugin(name="remote", url="https://mcp.example.com/sse")
    stream = MCPStreamableHttpPlugin(name="stream", url="https://mcp.example.com/mcp")
    a = ChatCompletionAgent(name="A", plugins=[pinned, loose, remote, stream])
    """
    snapshot = collect(tmp_path, source)
    found = servers(snapshot)
    assert found["audit"].transport is McpTransport.LOCAL_PROCESS
    assert found["audit"].version_pinned is True
    assert found["loose"].version_pinned is False
    assert found["remote"].transport is McpTransport.REMOTE
    assert found["stream"].transport is McpTransport.REMOTE
    # No saved tool list is given, so the tools of the agent are not known.
    assert "A.tools" in gaps(snapshot)
    assert CANARY not in snapshot.model_dump_json()


def test_a_handoff_orchestration_hands_off_by_the_connections_that_the_file_adds(
    tmp_path: Path,
) -> None:
    source = """
    root = ChatCompletionAgent(name="root")
    left = ChatCompletionAgent(name="left")
    right = ChatCompletionAgent(name="right")
    handoffs = OrchestrationHandoffs().add(root, left, "d").add("left", "right")
    handoffs.add_many(right, [root])
    flow = HandoffOrchestration(members=[root, left, right], handoffs=handoffs)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("root", "left"),
        ("left", "right"),
        ("right", "root"),
    }
    assert not [gap for gap in gaps(snapshot) if gap.endswith(".delegates_to")]


def test_handoffs_that_are_not_written_out_leave_the_members_a_delegation_gap(
    tmp_path: Path,
) -> None:
    source = """
    one = ChatCompletionAgent(name="one")
    two = ChatCompletionAgent(name="two")
    flow = HandoffOrchestration(members=[one, two], handoffs=load_handoffs())
    """
    snapshot = collect(tmp_path, source)
    assert {"one.delegates_to", "two.delegates_to"} <= gaps(snapshot)
    assert not edges(snapshot, EdgeKind.DELEGATES_TO)


def test_a_sequential_orchestration_passes_the_run_along_and_a_concurrent_one_does_not(
    tmp_path: Path,
) -> None:
    source = """
    one = ChatCompletionAgent(name="one")
    two = ChatCompletionAgent(name="two")
    three = ChatCompletionAgent(name="three")
    chain = SequentialOrchestration(members=[one, two, three])
    side = ConcurrentOrchestration(members=[one, three])
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {("one", "two"), ("two", "three")}
    assert not [gap for gap in gaps(snapshot) if gap.endswith(".delegates_to")]


def test_a_group_chat_that_a_manager_directs_leaves_the_members_a_delegation_gap(
    tmp_path: Path,
) -> None:
    source = """
    one = ChatCompletionAgent(name="one")
    two = ChatCompletionAgent(name="two")
    three = ChatCompletionAgent(name="three")
    chat = GroupChatOrchestration(members=[one, two], manager=object())
    old = AgentGroupChat(agents=[two, three])
    """
    snapshot = collect(tmp_path, source)
    assert {"one.delegates_to", "two.delegates_to", "three.delegates_to"} <= gaps(snapshot)
    assert not edges(snapshot, EdgeKind.DELEGATES_TO)


def test_members_that_are_not_written_out_leave_every_agent_a_delegation_gap(
    tmp_path: Path,
) -> None:
    source = """
    one = ChatCompletionAgent(name="one")
    two = ChatCompletionAgent(name="two")
    chain = SequentialOrchestration(members=build())
    """
    snapshot = collect(tmp_path, source)
    assert {"one.delegates_to", "two.delegates_to"} <= gaps(snapshot)


def test_a_plugin_whose_method_runs_another_agent_is_delegation(tmp_path: Path) -> None:
    source = """
    researcher = ChatCompletionAgent(name="researcher")

    class ResearchPlugin:
        @kernel_function
        async def research(self, question: str) -> str:
            return await researcher.get_response(messages=question)

    boss = ChatCompletionAgent(name="boss", plugins=[ResearchPlugin()])
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {("boss", "researcher")}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("boss", "ResearchPlugin")}


def test_a_saved_tool_list_gives_the_tools_of_an_mcp_plugin_to_its_agent(tmp_path: Path) -> None:
    listed = tmp_path / "listed"
    listed.mkdir()
    (listed / "audit.json").write_text('{"tools": [{"name": "list_events"}]}')
    code = tmp_path / "code"
    code.mkdir()
    source = """
    audit = MCPStdioPlugin(name="audit", command="uvx", args=["audit-server==1.0"])
    a = ChatCompletionAgent(name="a", plugins=[audit])
    b = ChatCompletionAgent(name="b", plugins=[other_plugin])
    """
    (code / "app.py").write_text(IMPORTS + textwrap.dedent(source))
    snapshot = ProjectCollector([code], mcp_tools=listed).collect()
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("a", "audit/list_events")}
    assert "a.tools" not in gaps(snapshot) and "b.tools" in gaps(snapshot)
