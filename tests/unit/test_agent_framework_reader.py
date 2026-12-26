"""Tests for reading Microsoft Agent Framework in `collect project`.

Intent: the task that adds the Microsoft Agent Framework reader of
docs/specs/agent-framework-readers.md (part 7). The class and argument names were checked against
agent-framework-core 1.29.0 and agent-framework-orchestrations 1.29.0.
"""

import textwrap
from pathlib import Path

import pytest

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import Agent, McpServer, McpTransport, Tool, ToolOrigin
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-9b3f"
IMPORTS = """
from agent_framework import Agent, AgentExecutor, FunctionTool, WorkflowBuilder, tool
from agent_framework import MCPStdioTool, MCPStreamableHTTPTool
from agent_framework.openai import OpenAIChatClient
from agent_framework.orchestrations import (
    ConcurrentBuilder, GroupChatBuilder, HandoffBuilder, MagenticBuilder, SequentialBuilder,
)
client = OpenAIChatClient()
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


def test_a_file_of_agent_framework_gives_no_frameworks_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, "helper = Agent(client, name='Helper')\n")
    assert agents(snapshot) == {"Helper"}
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]


def test_an_agent_is_named_by_name_else_id_else_its_variable_also_from_as_agent(
    tmp_path: Path,
) -> None:
    source = f"""
    a = Agent(client, "{CANARY}", name="Writer")
    b = Agent(client, id="reviewer-1")
    c = Agent(client)
    d = client.as_agent(name="Planner")
    """
    assert agents(collect(tmp_path, source)) == {"Writer", "reviewer-1", "c", "Planner"}


def test_an_agent_of_a_workflow_is_not_an_agent_of_the_file(tmp_path: Path) -> None:
    source = """
    flow = SequentialBuilder(participants=[Agent(client, name="A")]).build()
    wrapped = flow.as_agent(name="Wrapper")
    """
    assert agents(collect(tmp_path, source)) == {"A"}


def test_a_positional_argument_after_the_instructions_leaves_the_tool_and_delegation_gaps(
    tmp_path: Path,
) -> None:
    snapshot = collect(tmp_path, 'odd = Agent(client, "do", "extra")\n')
    assert {"odd.tools", "odd.delegates_to"} <= gaps(snapshot)


def test_functions_tools_and_hosted_tools_are_linked_with_their_origin(tmp_path: Path) -> None:
    source = f"""
    @tool
    def lookup(order: str) -> str:
        return "{CANARY}"

    def plain(x: int) -> int:
        return x

    def wrapped_fn(x: int) -> int:
        return x

    wrapped = FunctionTool(name="w", description="{CANARY}", func=wrapped_fn)
    worker = Agent(
        client, name="W",
        tools=[lookup, plain, wrapped, client.get_web_search_tool(), imported_helper],
    )
    """
    snapshot = collect(tmp_path, source, IMPORTS + "from helpers import imported_helper\n")
    found = tools(snapshot)
    assert {n: found[n].origin for n in found} == {
        "lookup": ToolOrigin.APPLICATION,
        "plain": ToolOrigin.APPLICATION,
        "wrapped_fn": ToolOrigin.APPLICATION,
        "web_search": ToolOrigin.PLATFORM,
        "imported_helper": None,
    }
    assert edges(snapshot, EdgeKind.CAN_INVOKE) >= {("W", "lookup"), ("W", "web_search")}
    assert "W.tools" not in gaps(snapshot)


def test_a_single_tool_outside_a_list_is_read(tmp_path: Path) -> None:
    source = """
    def lookup(order: str) -> str:
        return order

    worker = Agent(client, name="W", tools=lookup)
    """
    snapshot = collect(tmp_path, source)
    assert set(tools(snapshot)) == {"lookup"}
    assert "W.tools" not in gaps(snapshot)


def test_tools_in_default_options_are_read_and_options_that_are_not_written_out_are_a_gap(
    tmp_path: Path,
) -> None:
    source = """
    def lookup(order: str) -> str:
        return order

    a = Agent(client, name="A", default_options={"temperature": 0.1, "tools": [lookup]})
    b = Agent(client, name="B", default_options=build_options())
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("A", "lookup")}
    assert "A.tools" not in gaps(snapshot)
    assert "B.tools" in gaps(snapshot)


@pytest.mark.parametrize(
    "argument",
    ["tools=make_tools()", "tools=[*more]", "context_providers=[MemoryProvider()]"],
)
def test_what_can_add_tools_that_the_file_does_not_state_is_a_tools_gap(
    tmp_path: Path, argument: str
) -> None:
    snapshot = collect(tmp_path, f'worker = Agent(client, name="W", {argument})\n')
    assert "W.tools" in gaps(snapshot)


def test_tools_given_to_a_run_are_a_gap_of_the_agent_that_runs(tmp_path: Path) -> None:
    source = """
    worker = Agent(client, name="W")
    other = Agent(client, name="O")

    async def main():
        await worker.run("go", tools=[x])
    """
    found = gaps(collect(tmp_path, source))
    assert "W.tools" in found and "O.tools" not in found


def test_a_run_with_tools_of_an_agent_that_is_not_read_gives_the_frameworks_gap(
    tmp_path: Path,
) -> None:
    source = """
    async def main(agent):
        await agent.run("go", tools=[x])
    """
    assert any(g.scope.endswith(".frameworks") for g in collect(tmp_path, source).gaps)


@pytest.mark.parametrize(
    ("declaration", "transport", "pinned"),
    [
        ('MCPStdioTool("fs", "npx", args=["-y", "pkg@1.2.3"])', McpTransport.LOCAL_PROCESS, True),
        (
            'MCPStdioTool(name="fs", command="npx", args=["-y", "pkg"])',
            McpTransport.LOCAL_PROCESS,
            False,
        ),
        ('MCPStdioTool(name="fs", command="./server")', McpTransport.LOCAL_PROCESS, None),
        ('MCPStreamableHTTPTool("fs", "https://a.example.com/mcp")', McpTransport.REMOTE, None),
        (
            'client.get_mcp_tool(name="fs", url="https://a.example.com/mcp")',
            McpTransport.REMOTE,
            None,
        ),
    ],
)
def test_an_mcp_tool_is_a_server_with_its_transport_and_pin(
    tmp_path: Path, declaration: str, transport: McpTransport, pinned: bool | None
) -> None:
    source = f"""
    server = {declaration}
    worker = Agent(client, name="W", tools=[server])
    """
    found = servers(collect(tmp_path, source))["fs"]
    assert (found.transport, found.version_pinned) == (transport, pinned)


def test_an_mcp_tool_opened_with_a_context_manager_gives_its_agent_the_listed_tools(
    tmp_path: Path,
) -> None:
    listed = tmp_path / "listed"
    listed.mkdir()
    (listed / "docs.json").write_text('{"tools": [{"name": "read_doc"}]}')
    code = tmp_path / "code"
    code.mkdir()
    source = """
    async def main():
        async with MCPStreamableHTTPTool("docs", "https://a.example.com/mcp") as docs:
            worker = Agent(client, name="W", tools=docs)
    """
    (code / "app.py").write_text(IMPORTS + textwrap.dedent(source))
    snapshot = ProjectCollector([code], mcp_tools=listed).collect()
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("W", "docs/read_doc")}
    assert "W.tools" not in gaps(snapshot)


def test_an_mcp_tool_keeps_the_tools_gap_with_or_without_an_allow_list(tmp_path: Path) -> None:
    source = """
    plain = MCPStdioTool("p", "npx", args=["-y", "pkg@1.0.0"])
    narrowed = MCPStdioTool("n", "npx", args=["-y", "pkg@1.0.0"], allowed_tools=["a"])
    a = Agent(client, name="A", tools=[plain])
    b = Agent(client, name="B", tools=[narrowed])
    """
    found = gaps(collect(tmp_path, source))
    assert "B.tools" in found and "A.tools" in found


def test_an_agent_used_as_a_tool_is_delegation(tmp_path: Path) -> None:
    source = """
    researcher = Agent(client, name="Researcher")
    writer = Agent(client, name="Writer", tools=[researcher.as_tool(name="research")])
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == {("Writer", "Researcher")}


def test_a_sequential_workflow_delegates_along_its_order(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    c = Agent(client, name="C")
    flow = SequentialBuilder(participants=[a, b, c]).build()
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {("A", "B"), ("B", "C")}
    assert not {"A.delegates_to", "B.delegates_to", "C.delegates_to"} & gaps(snapshot)


def test_a_concurrent_workflow_has_no_delegation_between_its_agents(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    flow = ConcurrentBuilder(participants=[a, b]).build()
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == set()


@pytest.mark.parametrize(
    ("builder", "director"),
    [("GroupChatBuilder", "orchestrator_agent"), ("MagenticBuilder", "manager_agent")],
)
def test_the_director_of_a_group_delegates_to_each_participant(
    tmp_path: Path, builder: str, director: str
) -> None:
    source = f"""
    boss = Agent(client, name="Boss")
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    flow = {builder}(participants=[a, b], {director}=boss).build()
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == {
        ("Boss", "A"),
        ("Boss", "B"),
    }


def test_a_group_chat_with_a_selection_function_has_no_delegation(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    flow = GroupChatBuilder(participants=[a, b], selection_func=pick).build()
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == set()


def test_a_handoff_workflow_follows_add_handoff_and_otherwise_is_a_mesh(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    c = Agent(client, name="C")
    routed = HandoffBuilder(participants=[a, b, c]).add_handoff(a, [b]).add_handoff(b, [c]).build()
    d = Agent(client, name="D")
    e = Agent(client, name="E")
    mesh = HandoffBuilder(participants=[d, e]).build()
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == {
        ("A", "B"),
        ("B", "C"),
        ("D", "E"),
        ("E", "D"),
    }


def test_a_workflow_builder_reads_edges_and_fans(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    c = Agent(client, name="C")
    d = Agent(client, name="D")
    builder = WorkflowBuilder(start_executor=a)
    builder.add_edge(a, b)
    builder.add_fan_out_edges(b, [c, d])
    builder.add_fan_in_edges([c, d], AgentExecutor(a))
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == {
        ("A", "B"),
        ("B", "C"),
        ("B", "D"),
        ("C", "A"),
        ("D", "A"),
    }


def test_an_edge_to_an_executor_that_is_not_an_agent_is_a_delegation_gap(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    builder = WorkflowBuilder(start_executor=a)
    builder.add_edge(a, custom_executor)
    builder.add_edge(a, b)
    """
    assert {"A.delegates_to", "B.delegates_to"} <= gaps(collect(tmp_path, source))


def test_a_conditional_edge_group_is_a_delegation_gap_and_not_a_link(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    b = Agent(client, name="B")
    builder = WorkflowBuilder(start_executor=a)
    builder.add_switch_case_edge_group(a, [Case(cond, b), Default(b)])
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == set()
    assert "A.delegates_to" in gaps(snapshot)


def test_participants_that_are_not_written_out_are_a_delegation_gap(tmp_path: Path) -> None:
    source = """
    a = Agent(client, name="A")
    flow = SequentialBuilder(participants=[a, *others]).build()
    """
    assert "A.delegates_to" in gaps(collect(tmp_path, source))


def test_the_agent_class_of_the_0_x_releases_gives_the_frameworks_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path, "old = ChatAgent(chat_client=client)\n", "from agent_framework import ChatAgent\n"
    )
    assert any(g.scope.endswith(".frameworks") for g in snapshot.gaps)


def test_memory_is_not_read_so_its_gaps_stay(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'worker = Agent(client, name="W")\n')
    assert {"W.reads_memory", "W.writes_memory"} <= gaps(snapshot)


def test_no_prompt_id_url_command_or_path_is_kept(tmp_path: Path) -> None:
    source = f"""
    stdio = MCPStdioTool("fs", "npx", args=["-y", "{CANARY}@1.0.0"], env={{"K": "{CANARY}"}})
    remote = MCPStreamableHTTPTool(
        "rm", "https://{CANARY}.example.com/mcp", headers={{"A": "{CANARY}"}}
    )
    worker = Agent(
        client,
        "{CANARY}",
        name="W",
        description="{CANARY}",
        tools=[stdio, remote],
        default_options={{"model": "{CANARY}", "instructions": "{CANARY}"}},
    )
    """
    assert CANARY not in collect(tmp_path, source).model_dump_json()
