"""Tests for reading Pydantic AI in `collect project`.

Intent: the task that adds the Pydantic AI reader of docs/specs/agent-framework-readers.md (part
Pydantic AI). The class and argument names were checked against pydantic-ai-slim 2.84.0 and
fastmcp-slim 4.2.11.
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
from pydantic_ai import Agent, Tool
from pydantic_ai.capabilities import MCP, Hooks, NativeTool, Thinking, Toolset, WebSearch
from pydantic_ai.common_tools.duckduckgo import duckduckgo_search_tool
from pydantic_ai.mcp import MCPToolset, load_mcp_toolsets
from pydantic_ai.native_tools import WebSearchTool
from pydantic_ai.toolsets import FunctionToolset
from fastmcp.client.transports import NpxStdioTransport, StdioTransport, UvxStdioTransport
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


def test_a_file_of_pydantic_ai_gives_no_frameworks_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, "helper = Agent('openai:gpt-5', name='Helper')\n")
    assert agents(snapshot) == {"Helper"}
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]


def test_an_agent_is_named_by_name_else_by_its_variable_also_with_type_arguments(
    tmp_path: Path,
) -> None:
    source = f"""
    named = Agent[int, str]("openai:gpt-5", name="Writer", instructions="{CANARY}")
    plain = Agent("openai:gpt-5")
    """
    assert agents(collect(tmp_path, source)) == {"Writer", "plain"}


def test_a_positional_argument_after_the_model_leaves_the_tool_and_delegation_gaps(
    tmp_path: Path,
) -> None:
    snapshot = collect(tmp_path, 'odd = Agent("openai:gpt-5", "extra")\n')
    assert {"odd.tools", "odd.delegates_to"} <= gaps(snapshot)


def test_decorated_functions_and_tool_lists_are_application_tools_of_their_agent(
    tmp_path: Path,
) -> None:
    source = """
    def lookup_order(order_id: str) -> str:
        return order_id

    def refund(order_id: str) -> str:
        return order_id

    support = Agent("openai:gpt-5", name="Support", tools=[lookup_order, Tool(refund)])

    @support.tool_plain
    def cancel(order_id: str) -> str:
        return order_id

    @support.tool(retries=2)
    async def escalate(ctx, order_id: str) -> str:
        return order_id

    other = Agent("openai:gpt-5", name="Other")
    """
    snapshot = collect(tmp_path, source)
    found = tools(snapshot)
    assert set(found) == {"lookup_order", "refund", "cancel", "escalate"}
    assert {tool.origin for tool in found.values()} == {ToolOrigin.APPLICATION}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("Support", name) for name in found}
    assert "Support.tools" not in gaps(snapshot)


def test_library_tools_are_platform_tools_and_an_imported_name_is_unknown(tmp_path: Path) -> None:
    source = """
    searcher = Agent(
        "openai:gpt-5",
        name="Searcher",
        tools=[duckduckgo_search_tool(), partner_tool],
        capabilities=[WebSearch(), Thinking(), NativeTool(WebSearchTool())],
    )
    """
    snapshot = collect(tmp_path, source, IMPORTS + "from partner import partner_tool\n")
    found = tools(snapshot)
    assert found["duckduckgo_search_tool"].origin is ToolOrigin.PLATFORM
    assert found["web_search"].origin is ToolOrigin.PLATFORM
    assert found["WebSearchTool"].origin is ToolOrigin.PLATFORM
    assert found["partner_tool"].origin is None
    assert "Searcher.tools" not in gaps(snapshot)


@pytest.mark.parametrize(
    "argument",
    [
        "capabilities=[Hooks()]",
        "capabilities=capabilities_of_the_app",
        "toolsets=[make_toolset]",
        "toolsets=toolsets_of_the_app",
        "tools=tools_of_the_app",
    ],
)
def test_what_the_reader_cannot_list_is_a_tools_gap(tmp_path: Path, argument: str) -> None:
    snapshot = collect(tmp_path, f'worker = Agent("openai:gpt-5", name="W", {argument})\n')
    assert "W.tools" in gaps(snapshot)


def test_a_toolset_wrapper_keeps_the_tools_it_holds_and_a_gap_for_their_names(
    tmp_path: Path,
) -> None:
    source = """
    def search(query: str) -> str:
        return query

    toolset = FunctionToolset([search])

    @toolset.tool_plain
    def read(path: str) -> str:
        return path

    worker = Agent("openai:gpt-5", name="W", toolsets=[toolset.prefixed("docs")])
    plain = Agent("openai:gpt-5", name="P", toolsets=[toolset])
    """
    snapshot = collect(tmp_path, source)
    assert set(tools(snapshot)) == {"search", "read"}
    assert "W.tools" in gaps(snapshot)
    assert "P.tools" not in gaps(snapshot)


@pytest.mark.parametrize(
    ("client", "transport", "pinned"),
    [
        ('"https://mcp.example.com/mcp"', McpTransport.REMOTE, None),
        ('"server.py"', McpTransport.LOCAL_PROCESS, None),
        (
            'StdioTransport(command="npx", args=["-y", "@acme/orders@3.1.0"])',
            McpTransport.LOCAL_PROCESS,
            True,
        ),
        (
            'StdioTransport(command="uvx", args=["acme-notes"])',
            McpTransport.LOCAL_PROCESS,
            False,
        ),
        ('NpxStdioTransport(package="@acme/orders@3.1.0")', McpTransport.LOCAL_PROCESS, True),
        ('UvxStdioTransport("acme-notes")', McpTransport.LOCAL_PROCESS, False),
        (
            'UvxStdioTransport("acme-notes", from_package="acme-notes==1.2.0")',
            McpTransport.LOCAL_PROCESS,
            True,
        ),
    ],
)
def test_mcp_toolset_states_transport_and_pin_from_its_client(
    tmp_path: Path, client: str, transport: McpTransport, pinned: bool | None
) -> None:
    snapshot = collect(
        tmp_path,
        f"server = MCPToolset({client})\n"
        'worker = Agent("openai:gpt-5", name="W", toolsets=[server])\n',
    )
    found = servers(snapshot)["server"]
    assert (found.transport, found.version_pinned) == (transport, pinned)


def test_a_server_given_by_the_mcp_capability_is_remote(tmp_path: Path) -> None:
    source = """
    docs = MCP(url="https://a.example.com/mcp", id="docs")
    worker = Agent("openai:gpt-5", name="W", capabilities=[docs])
    """
    assert servers(collect(tmp_path, source))["docs"].transport is McpTransport.REMOTE


def test_a_server_list_loaded_at_run_time_is_a_tools_gap(tmp_path: Path) -> None:
    source = """
    worker = Agent("openai:gpt-5", name="W", toolsets=load_mcp_toolsets("mcp.json"))
    """
    assert "W.tools" in gaps(collect(tmp_path, source))


def test_a_tool_that_runs_another_agent_is_delegation(tmp_path: Path) -> None:
    source = """
    researcher = Agent("openai:gpt-5", name="Researcher")
    writer = Agent("openai:gpt-5", name="Writer")

    @writer.tool_plain
    async def research(topic: str) -> str:
        result = await researcher.run(topic)
        return result.output

    @researcher.tool_plain
    def count(text: str) -> int:
        return len(text)
    """
    assert edges(collect(tmp_path, source), EdgeKind.DELEGATES_TO) == {("Writer", "Researcher")}


def test_an_agent_built_from_a_specification_gives_the_frameworks_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'worker = Agent.from_file("agent.yaml")\n')
    assert any(g.scope.endswith(".frameworks") for g in snapshot.gaps)


def test_memory_is_not_read_so_its_gaps_stay(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'worker = Agent("openai:gpt-5", name="W")\n')
    assert {"W.reads_memory", "W.writes_memory"} <= gaps(snapshot)


def test_no_prompt_id_url_command_or_path_is_kept(tmp_path: Path) -> None:
    source = f"""
    stdio = StdioTransport(command="npx", args=["-y", "{CANARY}@1.0.0"], env={{"K": "{CANARY}"}})
    server = MCPToolset(stdio)
    headers = {{"Authorization": "{CANARY}"}}
    remote = MCPToolset("https://{CANARY}.example.com/mcp", headers=headers)
    worker = Agent(
        "openai:{CANARY}",
        name="W",
        instructions="{CANARY}",
        system_prompt="{CANARY}",
        description="{CANARY}",
        toolsets=[server, remote],
        capabilities=[MCP(url="https://{CANARY}.example.com", authorization_token="{CANARY}")],
    )
    """
    assert CANARY not in collect(tmp_path, source).model_dump_json()
