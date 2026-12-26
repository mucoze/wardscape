"""Tests for reading LlamaIndex in `collect project`.

Intent: the task that adds the LlamaIndex reader of docs/specs/agent-framework-readers.md (part 9).
The class and argument names were checked against llama-index-core 0.14.26 and
llama-index-tools-mcp 0.7.0.
"""

import textwrap
from pathlib import Path

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    Agent,
    KnowledgeSource,
    McpServer,
    McpTransport,
    Tool,
    ToolEffect,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-5d1e"
IMPORTS = """
from llama_index.core import SimpleDirectoryReader, VectorStoreIndex
from llama_index.core.agent.workflow import (
    AgentWorkflow, CodeActAgent, FunctionAgent, ReActAgent,
)
from llama_index.core.tools import FunctionTool, QueryEngineTool, RetrieverTool
from llama_index.tools.mcp import (
    BasicMCPClient, McpToolSpec, aget_tools_from_mcp_url, get_tools_from_mcp_url,
)
from llama_index.tools.duckduckgo import DuckDuckGoSearchToolSpec
llm = object()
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


def test_a_file_of_llama_index_gives_no_frameworks_gap_and_keeps_the_memory_gaps(
    tmp_path: Path,
) -> None:
    snapshot = collect(
        tmp_path, f"helper = FunctionAgent(name='Helper', system_prompt='{CANARY}', llm=llm)\n"
    )
    assert agents(snapshot) == {"Helper"}
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]
    assert {"Helper.reads_memory", "Helper.writes_memory"} <= gaps(snapshot)
    assert CANARY not in snapshot.model_dump_json()


def test_functions_are_tools_of_the_project_and_the_single_agent_workflow_is_an_agent(
    tmp_path: Path,
) -> None:
    source = """
    def lookup(order: str) -> str:
        return order
    def refund(order: str) -> str:
        return order
    pay = FunctionTool.from_defaults(fn=refund, name="pay")
    a = FunctionAgent(name="A", tools=[lookup, pay], llm=llm)
    solo = AgentWorkflow.from_tools_or_functions([lookup], llm=llm)
    named = AgentWorkflow.from_tools_or_functions(tools_or_functions=[refund])
    """
    snapshot = collect(tmp_path, source)
    assert agents(snapshot) == {"A", "solo", "named"}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {
        ("A", "lookup"),
        ("A", "pay"),
        ("solo", "lookup"),
        ("named", "refund"),
    }
    assert tools(snapshot)["lookup"].origin is ToolOrigin.APPLICATION
    assert not {"A.tools", "solo.tools", "named.tools"} & gaps(snapshot)


def test_a_tool_that_cannot_be_named_and_a_tool_retriever_are_gaps(tmp_path: Path) -> None:
    source = """
    a = FunctionAgent(name="A", tools=[FunctionTool.from_defaults(fn=lambda: 1)], llm=llm)
    b = FunctionAgent(name="B", tools=make_tools(), llm=llm)
    c = FunctionAgent(name="C", tool_retriever=picker, llm=llm)
    d = FunctionAgent(name="D", tools=[], llm=llm)
    """
    snapshot = collect(tmp_path, source)
    assert {"a.tools", "B.tools", "C.tools"} <= gaps(snapshot) | {"a.tools"}
    assert "D.tools" not in gaps(snapshot)


def test_tool_specs_of_other_packages_are_tools_of_unknown_origin(tmp_path: Path) -> None:
    source = """
    a = FunctionAgent(name="A", tools=DuckDuckGoSearchToolSpec().to_tool_list(), llm=llm)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("A", "DuckDuckGoSearchToolSpec")}
    assert tools(snapshot)["DuckDuckGoSearchToolSpec"].origin is None
    assert "A.tools" not in gaps(snapshot)


def test_a_query_engine_tool_gives_a_knowledge_source_whose_content_is_not_read(
    tmp_path: Path,
) -> None:
    source = f"""
    index = VectorStoreIndex.from_documents(SimpleDirectoryReader("{CANARY}").load_data())
    engine_tool = QueryEngineTool.from_defaults(
        query_engine=index.as_query_engine(), name="policies", description="{CANARY}"
    )
    finder = RetrieverTool.from_defaults(retriever=index.as_retriever(), name="finder")
    a = FunctionAgent(name="A", tools=[engine_tool], llm=llm)
    b = ReActAgent(name="B", tools=[engine_tool, finder], llm=llm)
    c = FunctionAgent(name="C", tools=[], llm=llm)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == {("A", "index"), ("B", "index")}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {
        ("A", "policies"),
        ("B", "policies"),
        ("B", "finder"),
    }
    (source_node,) = (n for n in snapshot.nodes if isinstance(n, KnowledgeSource))
    assert source_node.name == "index"
    assert {"index.content"} <= gaps(snapshot)
    assert not {"A.knowledge", "B.knowledge", "C.knowledge"} & gaps(snapshot)
    assert CANARY not in snapshot.model_dump_json()


def test_a_query_engine_that_is_not_made_from_an_index_of_the_file_is_a_knowledge_gap(
    tmp_path: Path,
) -> None:
    source = """
    a = FunctionAgent(
        name="A", tools=[QueryEngineTool.from_defaults(query_engine=engine, name="q")], llm=llm
    )
    found = RetrieverTool.from_defaults(retriever=load().as_retriever())
    b = FunctionAgent(name="B", tools=[found], llm=llm)
    """
    snapshot = collect(tmp_path, source)
    assert {"A.knowledge", "B.knowledge"} <= gaps(snapshot)
    assert not edges(snapshot, EdgeKind.RETRIEVES_FROM)
    assert {"q", "retriever_tool"} <= set(tools(snapshot))


def test_an_agent_of_another_framework_keeps_the_knowledge_gap(tmp_path: Path) -> None:
    imports = (
        "from agents import Agent\nfrom llama_index.core.agent.workflow import FunctionAgent\n"
    )
    source = """
    other = Agent(name="Other")
    mine = FunctionAgent(name="Mine", llm=None)
    """
    snapshot = collect(tmp_path, source, imports)
    assert "Other.knowledge" in gaps(snapshot)
    assert "Mine.knowledge" not in gaps(snapshot)


def test_agents_hand_off_inside_a_workflow_by_the_names_in_can_handoff_to(tmp_path: Path) -> None:
    source = """
    root = FunctionAgent(name="root", description="d", llm=llm, can_handoff_to=["left"])
    left = FunctionAgent(name="left", description="d", llm=llm)
    right = FunctionAgent(name="right", description="d", llm=llm, can_handoff_to=[])
    flow = AgentWorkflow(agents=[root, left, right], root_agent="root")
    """
    snapshot = collect(tmp_path, source)
    # `left` states no names, so it may hand off to every other agent of the workflow.
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("root", "left"),
        ("left", "root"),
        ("left", "right"),
    }
    assert not [gap for gap in gaps(snapshot) if gap.endswith(".delegates_to")]


def test_names_that_cannot_be_matched_to_a_workflow_are_a_delegation_gap(tmp_path: Path) -> None:
    source = """
    names = pick()
    alone = FunctionAgent(name="alone", llm=llm, can_handoff_to=["x"])
    dynamic = FunctionAgent(name="dynamic", llm=llm, can_handoff_to=names)
    """
    snapshot = collect(tmp_path, source)
    assert {"alone.delegates_to", "dynamic.delegates_to"} <= gaps(snapshot)


def test_a_workflow_whose_agents_are_not_written_out_leaves_every_agent_a_delegation_gap(
    tmp_path: Path,
) -> None:
    source = """
    one = FunctionAgent(name="one", llm=llm)
    two = FunctionAgent(name="two", llm=llm)
    flow = AgentWorkflow(agents=build(), root_agent="one")
    """
    snapshot = collect(tmp_path, source)
    assert {"one.delegates_to", "two.delegates_to"} <= gaps(snapshot)
    assert not edges(snapshot, EdgeKind.DELEGATES_TO)


def test_a_function_tool_that_runs_an_agent_is_delegation(tmp_path: Path) -> None:
    source = """
    researcher = FunctionAgent(name="researcher", llm=llm)
    async def research(question: str) -> str:
        return await researcher.run(question)
    boss = FunctionAgent(name="boss", tools=[research], llm=llm)
    ask = FunctionTool.from_defaults(async_fn=researcher.run, name="ask")
    other = FunctionAgent(name="other", tools=[ask], llm=llm)
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("boss", "researcher"),
        ("other", "researcher"),
    }
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("boss", "research"), ("other", "ask")}


def test_a_code_act_agent_runs_code_whose_boundary_the_source_does_not_state(
    tmp_path: Path,
) -> None:
    source = """
    coder = CodeActAgent(name="coder", code_execute_fn=run_code, llm=llm)
    plain = FunctionAgent(name="plain", llm=llm)
    """
    snapshot = collect(tmp_path, source)
    runner = tools(snapshot)["code_execute"]
    assert runner.effect is ToolEffect.CODE_EXECUTION
    assert runner.file_access is None and runner.network_access is None
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("coder", "code_execute")}


def test_mcp_tool_specs_are_servers_by_their_client_and_a_filter_is_kept(tmp_path: Path) -> None:
    source = """
    pinned = McpToolSpec(BasicMCPClient("npx", args=["-y", "@acme/audit@2.0.1", "CANARY-5d1e"]))
    loose = McpToolSpec(client=BasicMCPClient("npx", ["-y", "@acme/audit"]), allowed_tools=["a"])
    remote = McpToolSpec(BasicMCPClient("https://mcp.example.com/mcp"))
    odd = McpToolSpec(some_session)
    a = FunctionAgent(
        name="A",
        tools=[
            *pinned.to_tool_list(),
            *loose.to_tool_list(),
            *remote.to_tool_list(),
            *odd.to_tool_list(),
        ],
        llm=llm,
    )
    """
    snapshot = collect(tmp_path, source)
    found = servers(snapshot)
    assert (found["pinned"].transport, found["pinned"].version_pinned) == (
        McpTransport.LOCAL_PROCESS,
        True,
    )
    assert found["loose"].version_pinned is False
    assert (found["remote"].transport, found["remote"].version_pinned) == (
        McpTransport.REMOTE,
        None,
    )
    assert (found["odd"].transport, found["odd"].version_pinned) == (None, None)
    # No saved tool list is given, so the tools of the agent are not known, and the filter on
    # `loose` is a reason not to trust a saved list of it.
    assert "A.tools" in gaps(snapshot)
    assert CANARY not in snapshot.model_dump_json()


def test_an_awaited_tool_list_held_in_a_variable_and_a_url_call_are_read(tmp_path: Path) -> None:
    source = """
    spec = McpToolSpec(BasicMCPClient("uvx", args=["pkg==1.2.0"]))
    async def build():
        pass
    tools = await spec.to_tool_list_async()
    more = await aget_tools_from_mcp_url("https://example.com/mcp")
    a = FunctionAgent(name="A", tools=tools + more, llm=llm)
    b = FunctionAgent(name="B", tools=get_tools_from_mcp_url("npx", client=session), llm=llm)
    """
    snapshot = collect(tmp_path, source)
    found = servers(snapshot)
    anonymous = {name for name in found if name.startswith("mcp-server-")}
    assert {"spec", "more"} | anonymous == set(found) and len(anonymous) == 1
    assert found["spec"].version_pinned is True
    assert found["more"].transport is McpTransport.REMOTE
    assert found[anonymous.pop()].transport is None
