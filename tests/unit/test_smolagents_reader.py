"""Tests for reading smolagents in `collect project`.

Intent: the task that adds the smolagents reader of docs/specs/agent-framework-readers.md (part 8).
The class and argument names were checked against smolagents 1.26.0.
"""

import textwrap
from pathlib import Path

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    Agent,
    FileAccess,
    McpServer,
    McpTransport,
    NetworkAccess,
    Tool,
    ToolEffect,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-9b3f"
IMPORTS = """
from mcp import StdioServerParameters
from smolagents import (
    CodeAgent, DuckDuckGoSearchTool, MCPClient, PythonInterpreterTool, Tool, ToolCallingAgent,
    ToolCollection, VisitWebpageTool, tool,
)
model = object()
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


def test_a_file_of_smolagents_gives_no_frameworks_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path, "helper = ToolCallingAgent(tools=[], model=model, name='Helper')\n"
    )
    assert agents(snapshot) == {"Helper"}
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]


def test_an_agent_is_named_by_name_else_its_variable_and_takes_tools_by_position(
    tmp_path: Path,
) -> None:
    source = f"""
    @tool
    def lookup(order: str) -> str:
        '''{CANARY}'''
        return order
    a = CodeAgent([lookup], model, name="Writer")
    b = ToolCallingAgent(tools=[lookup], model=model)
    """
    snapshot = collect(tmp_path, source)
    assert agents(snapshot) == {"Writer", "b"}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) >= {("Writer", "lookup"), ("b", "lookup")}
    assert tools(snapshot)["lookup"].origin is ToolOrigin.APPLICATION


def test_an_undecorated_function_and_a_positional_argument_after_the_model_are_gaps(
    tmp_path: Path,
) -> None:
    source = """
    def plain(order: str) -> str:
        return order
    a = ToolCallingAgent([plain], model)
    b = ToolCallingAgent([], model, "extra")
    """
    assert {"a.tools", "b.tools", "b.delegates_to"} <= gaps(collect(tmp_path, source))


def test_tools_of_the_library_and_a_class_of_the_project_are_linked(tmp_path: Path) -> None:
    source = """
    class StockTool(Tool):
        name = "stock"
    a = ToolCallingAgent([DuckDuckGoSearchTool(), VisitWebpageTool(), StockTool()], model)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {
        ("a", "web_search"),
        ("a", "visit_webpage"),
        ("a", "StockTool"),
    }
    assert tools(snapshot)["StockTool"].origin is ToolOrigin.APPLICATION
    assert tools(snapshot)["web_search"].origin is None
    assert "a.tools" not in gaps(snapshot)


def test_a_tool_from_a_space_is_third_party_and_other_loaders_are_a_gap(tmp_path: Path) -> None:
    source = """
    image = Tool.from_space("owner/space", name="image_maker", description="x")
    a = CodeAgent([image], model)
    b = CodeAgent([Tool.from_hub("owner/tool", trust_remote_code=True)], model)
    c = CodeAgent([Tool.from_space("owner/space", name="drawer", description="x")], model)
    """
    snapshot = collect(tmp_path, source)
    assert tools(snapshot)["drawer"].origin is ToolOrigin.THIRD_PARTY
    assert {"b.tools"} <= gaps(snapshot)
    assert "c.tools" not in gaps(snapshot)


def test_base_tools_depend_on_the_agent_class(tmp_path: Path) -> None:
    source = """
    code = CodeAgent([], model, add_base_tools=True)
    calling = ToolCallingAgent([], model, add_base_tools=True)
    plain = ToolCallingAgent([], model, add_base_tools=False)
    unknown = ToolCallingAgent([], model, add_base_tools=flag)
    """
    snapshot = collect(tmp_path, source)
    invoked = edges(snapshot, EdgeKind.CAN_INVOKE)
    assert {t for a, t in invoked if a == "calling"} == {
        "web_search",
        "visit_webpage",
        "python_interpreter",
    }
    assert {t for a, t in invoked if a == "code"} >= {"web_search", "visit_webpage"}
    assert not [pair for pair in invoked if pair[0] == "plain"]
    assert "unknown.tools" in gaps(snapshot)


def test_managed_agents_are_delegation_and_a_list_that_is_not_written_out_is_a_gap(
    tmp_path: Path,
) -> None:
    source = """
    searcher = ToolCallingAgent([], model, name="searcher", description="finds")
    reviewer = ToolCallingAgent([], model, name="reviewer", description="checks")
    manager = CodeAgent([], model, name="manager", managed_agents=[searcher, reviewer])
    lost = CodeAgent([], model, name="lost", managed_agents=others)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("manager", "searcher"),
        ("manager", "reviewer"),
    }
    assert "lost.delegates_to" in gaps(snapshot)
    assert "manager.delegates_to" not in gaps(snapshot)


def test_a_relationship_changed_after_creation_is_a_gap(tmp_path: Path) -> None:
    source = """
    worker = ToolCallingAgent([], model, name="worker")
    boss = CodeAgent([], model, name="boss")
    boss.managed_agents = {"worker": worker}
    boss.tools["extra"] = object()
    """
    assert {"boss.delegates_to", "boss.tools"} <= gaps(collect(tmp_path, source))


def test_a_code_agent_runs_code_and_the_boundary_is_unknown_unless_the_source_opens_it(
    tmp_path: Path,
) -> None:
    source = """
    default = CodeAgent([], model, name="default")
    narrow = CodeAgent([], model, name="narrow", additional_authorized_imports=["json", "math"])
    sandboxed = CodeAgent([], model, name="sandboxed", executor_type="docker")
    plain = ToolCallingAgent([], model, name="plain")
    """
    snapshot = collect(tmp_path, source)
    runners = [t for t in snapshot.nodes if isinstance(t, Tool) and t.name == "python_executor"]
    assert len(runners) == 3
    for runner in runners:
        assert runner.effect is ToolEffect.CODE_EXECUTION
        assert runner.origin is ToolOrigin.APPLICATION
        assert runner.file_access is None and runner.network_access is None
    assert {a for a, _ in edges(snapshot, EdgeKind.CAN_INVOKE)} == {
        "default",
        "narrow",
        "sandboxed",
    }


def test_authorizing_every_import_in_the_local_interpreter_leaves_files_and_network_open(
    tmp_path: Path,
) -> None:
    source = """
    wide = CodeAgent([], model, name="wide", additional_authorized_imports=["*"])
    boxed = CodeAgent(
        [], model, name="boxed", executor_type="e2b", additional_authorized_imports=["*"]
    )
    custom = CodeAgent(
        [], model, name="custom", executor=mine, additional_authorized_imports=["*"]
    )
    """
    snapshot = collect(tmp_path, source)
    runners = {
        short(e.source): next(n for n in snapshot.nodes if n.id == e.target)
        for e in snapshot.edges
        if e.kind is EdgeKind.CAN_INVOKE
    }
    assert isinstance(runners["wide"], Tool)
    assert runners["wide"].file_access is FileAccess.FULL
    assert runners["wide"].network_access is NetworkAccess.OPEN
    for name in ("boxed", "custom"):
        node = runners[name]
        assert isinstance(node, Tool) and node.file_access is None and node.network_access is None


def test_the_python_interpreter_tool_is_code_execution_with_its_own_imports(tmp_path: Path) -> None:
    source = """
    a = ToolCallingAgent([PythonInterpreterTool(authorized_imports=["*"])], model, name="a")
    b = ToolCallingAgent([PythonInterpreterTool()], model, name="b")
    """
    snapshot = collect(tmp_path, source)
    found = [n for n in snapshot.nodes if isinstance(n, Tool) and n.name == "python_interpreter"]
    assert sorted(str(n.file_access) for n in found) == ["None", "full"]
    assert all(n.effect is ToolEffect.CODE_EXECUTION for n in found)


def test_an_mcp_client_is_a_server_with_its_transport_and_pin(tmp_path: Path) -> None:
    source = """
    pinned = MCPClient(StdioServerParameters(command="npx", args=["-y", "@acme/fs@1.2.0"]))
    floating = MCPClient(StdioServerParameters(command="npx", args=["-y", "@acme/fs"]))
    remote = MCPClient({"url": "https://example.com/mcp", "transport": "streamable-http"})
    unclear = MCPClient(parameters_from_elsewhere)
    """
    found = servers(collect(tmp_path, source))
    assert found["pinned"].transport is McpTransport.LOCAL_PROCESS
    assert found["pinned"].version_pinned is True
    assert found["floating"].version_pinned is False
    assert found["remote"].transport is McpTransport.REMOTE
    assert found["unclear"].transport is None and found["unclear"].version_pinned is None


def test_the_tools_of_a_client_give_its_agent_the_listed_tools_of_the_server(
    tmp_path: Path,
) -> None:
    listed = tmp_path / "listed"
    listed.mkdir()
    for server in ("mcp_tools", "client", "collection"):
        (listed / f"{server}.json").write_text(f'{{"tools": [{{"name": "{server}_op"}}]}}')
    code = tmp_path / "code"
    code.mkdir()
    source = """
    params = StdioServerParameters(command="uvx", args=["fs-server==1.0"])
    with MCPClient(params) as mcp_tools:
        a = ToolCallingAgent(mcp_tools, model, name="a")
    client = MCPClient({"url": "https://example.com/mcp"})
    b = ToolCallingAgent([DuckDuckGoSearchTool(), *client.get_tools()], model, name="b")
    with ToolCollection.from_mcp(params, trust_remote_code=True) as collection:
        c = CodeAgent([*collection.tools], model, name="c")
    d = CodeAgent(client.get_tools() + [VisitWebpageTool()], model, name="d")
    e = ToolCallingAgent(tools=other_tools, model=model, name="e")
    """
    (code / "app.py").write_text(IMPORTS + textwrap.dedent(source))
    snapshot = ProjectCollector([code], mcp_tools=listed).collect()
    invoked = edges(snapshot, EdgeKind.CAN_INVOKE)
    assert {
        ("a", "mcp_tools/mcp_tools_op"),
        ("b", "client/client_op"),
        ("c", "collection/collection_op"),
        ("d", "client/client_op"),
    } <= invoked
    assert not [pair for pair in invoked if pair[0] == "e"]
    assert gaps(snapshot) & {"a.tools", "b.tools", "c.tools", "d.tools"} == set()
    assert "e.tools" in gaps(snapshot)


def test_several_servers_in_one_client_give_the_frameworks_gap(tmp_path: Path) -> None:
    source = """
    both = MCPClient([{"url": "https://a.example.com/mcp"}, {"url": "https://b.example.com/mcp"}])
    """
    snapshot = collect(tmp_path, source)
    assert any(g.scope.endswith(".frameworks") for g in snapshot.gaps)
    assert not servers(snapshot)


def test_memory_is_not_read_so_its_gaps_stay(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'worker = CodeAgent([], model, name="W")\n')
    assert {"W.reads_memory", "W.writes_memory"} <= gaps(snapshot)


def test_no_prompt_url_command_path_or_import_is_kept(tmp_path: Path) -> None:
    source = f"""
    stdio = MCPClient(
        StdioServerParameters(command="npx", args=["-y", "{CANARY}@1.0.0"], env={{"K": "{CANARY}"}})
    )
    remote = MCPClient(
        {{"url": "https://{CANARY}.example.com/mcp", "headers": {{"A": "{CANARY}"}}}}
    )
    worker = CodeAgent(
        [*stdio.get_tools(), *remote.get_tools()],
        model,
        name="W",
        description="{CANARY}",
        instructions="{CANARY}",
        additional_authorized_imports=["{CANARY}"],
        executor_kwargs={{"host": "{CANARY}"}},
    )
    """
    assert CANARY not in collect(tmp_path, source).model_dump_json()
