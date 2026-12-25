"""Tests for the Strands Agents reader of `collect project`.

Intent: the task that reads Strands Agents under docs/specs/agent-framework-readers.md. The class
and argument names are those of strands-agents 1.71.0 and bedrock-agentcore 1.x.
"""

import textwrap
from pathlib import Path

import pytest

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    McpServer,
    McpTransport,
    MemoryScope,
    Tool,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

HEADER = """
from mcp import StdioServerParameters, stdio_client
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamablehttp_client
from strands import Agent, tool
from strands.memory import MemoryManager
from strands.multiagent import GraphBuilder, Swarm
from strands.session import FileSessionManager, RepositorySessionManager, S3SessionManager
from strands.tools.mcp import MCPClient
from strands_tools import calculator
"""


def collect(tmp_path: Path, source: str) -> Snapshot:
    (tmp_path / "app.py").write_text(HEADER + textwrap.dedent(source))
    return ProjectCollector([tmp_path]).collect()


def agent_ids(snapshot: Snapshot) -> dict[str, str]:
    return {n.name: n.id for n in snapshot.nodes if isinstance(n, Agent)}


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    names = {n.id: n.name for n in snapshot.nodes}
    return {(names[e.source], names[e.target]) for e in snapshot.edges if e.kind is kind}


def gaps(snapshot: Snapshot) -> dict[str, str]:
    return {g.scope: g.reason for g in snapshot.gaps}


def only_memory(snapshot: Snapshot) -> AgentMemory:
    (memory,) = (n for n in snapshot.nodes if isinstance(n, AgentMemory))
    return memory


def test_agents_are_named_by_name_then_agent_id_then_binding(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        a = Agent(name="Planner", agent_id="ignored")
        b = Agent(agent_id="coder-1")
        reviewer = Agent()
        """,
    )
    assert set(agent_ids(snapshot)) == {"Planner", "coder-1", "reviewer"}
    assert not any("frameworks" in scope for scope in gaps(snapshot))


def test_tools_have_the_origin_of_where_they_come_from(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        @tool
        def lookup(query: str) -> str:
            return query

        Agent(name="A", tools=[lookup, calculator])
        Agent(name="B", tools=["strands_tools.shell"])
        Agent(name="C", load_tools_from_directory=True)
        Agent(name="D", tools=[lookup], load_tools_from_directory=False)
        """,
    )
    origins = {n.name: n.origin for n in snapshot.nodes if isinstance(n, Tool)}
    assert origins == {"lookup": ToolOrigin.APPLICATION, "calculator": None}
    ids = agent_ids(snapshot)
    found = gaps(snapshot)
    assert [name for name in "ABCD" if f"{ids[name]}.tools" in found] == ["B", "C"]


def test_an_agent_or_as_tool_in_tools_is_delegation(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        researcher = Agent(name="Researcher")
        reviewer = Agent(name="Reviewer")
        Agent(name="Lead", tools=[researcher, reviewer.as_tool(name="review")])
        """,
    )
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("Lead", "Researcher"),
        ("Lead", "Reviewer"),
    }


def test_every_member_of_a_swarm_delegates_to_every_other(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        a = Agent(name="A")
        b = Agent(name="B")
        c = Agent(name="C")
        Swarm([a, b, c], entry_point=a)
        """,
    )
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        (x, y) for x in "ABC" for y in "ABC" if x != y
    }
    assert not any(scope.endswith(".delegates_to") for scope in gaps(snapshot))


def test_a_swarm_that_is_not_written_out_gives_its_known_members_a_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        a = Agent(name="A")
        b = Agent(name="B")
        Swarm(nodes=[a, b, make_agent()])
        """,
    )
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {("A", "B"), ("B", "A")}
    ids = agent_ids(snapshot)
    assert {scope for scope in gaps(snapshot) if scope.endswith(".delegates_to")} == {
        f"{ids['A']}.delegates_to",
        f"{ids['B']}.delegates_to",
    }


def test_a_graph_gives_one_edge_per_literal_edge(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        builder = GraphBuilder()
        intake = builder.add_node(Agent(name="Intake"), "intake")
        triage = builder.add_node(Agent(name="Triage"), "triage")
        billing = Agent(name="Billing")
        builder.add_node(billing, "billing")
        builder.add_edge("intake", "triage")
        builder.add_edge(triage, "billing")
        """,
    )
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("Intake", "Triage"),
        ("Triage", "Billing"),
    }
    assert not any(scope.endswith(".delegates_to") for scope in gaps(snapshot))


def test_a_graph_edge_that_is_not_understood_gives_its_members_a_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        builder = GraphBuilder()
        builder.add_node(Agent(name="Intake"), "intake")
        builder.add_node(Agent(name="Triage"), "triage")
        builder.add_edge("intake", next_step())
        """,
    )
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == set()
    assert {scope.split("/")[-1] for scope in gaps(snapshot) if "delegates_to" in scope} == {
        "Intake.delegates_to",
        "Triage.delegates_to",
    }


@pytest.mark.parametrize(
    ("construction", "scope"),
    [
        ('FileSessionManager(session_id="support", storage_dir=path)', MemoryScope.SHARED),
        ('S3SessionManager(session_id="support", bucket="b", prefix="p")', MemoryScope.SHARED),
        ("FileSessionManager(session_id=request_id)", None),
        ("FileSessionManager(session_id=f'user-{uid}')", None),
        ('RepositorySessionManager(session_id="x", session_repository=repo)', MemoryScope.SHARED),
        ("RepositorySessionManager(session_id=uid, session_repository=repo)", None),
    ],
)
def test_a_session_manager_is_shared_only_for_a_literal_id(
    tmp_path: Path, construction: str, scope: MemoryScope | None
) -> None:
    snapshot = collect(tmp_path, f"Agent(name='A', session_manager={construction})\n")
    memory = only_memory(snapshot)
    assert memory.scope is scope
    assert edges(snapshot, EdgeKind.READS_MEMORY) == {("A", memory.name)}
    assert edges(snapshot, EdgeKind.WRITES_MEMORY) == {("A", memory.name)}
    assert (f"{memory.id}.scope" in gaps(snapshot)) is (scope is None)
    assert not any(scope_.endswith("A.reads_memory") for scope_ in gaps(snapshot))


def test_an_unknown_backend_inside_a_function_has_no_scope(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        def build(repo):
            return Agent(
                name="A",
                session_manager=RepositorySessionManager(session_id="x", session_repository=repo),
            )
        """,
    )
    assert only_memory(snapshot).scope is None


def test_an_agentcore_session_manager_needs_a_literal_session_and_actor(tmp_path: Path) -> None:
    header = (
        "from bedrock_agentcore.memory.integrations.strands.config import AgentCoreMemoryConfig\n"
        "from bedrock_agentcore.memory.integrations.strands.session_manager import (\n"
        "    AgentCoreMemorySessionManager,\n)\n"
    )
    scopes: dict[str, MemoryScope | None] = {}
    for label, actor in (("both", '"support"'), ("one", "actor")):
        directory = tmp_path / label
        directory.mkdir()
        (directory / "app.py").write_text(
            HEADER
            + header
            + "config = AgentCoreMemoryConfig(\n"
            + f'    memory_id="m-1", session_id="s-1", actor_id={actor}\n)\n'
            + "Agent(name='A', session_manager=AgentCoreMemorySessionManager(config))\n"
        )
        scopes[label] = only_memory(ProjectCollector([directory]).collect()).scope
    assert scopes == {"both": MemoryScope.SHARED, "one": None}


def test_a_memory_manager_is_memory_with_a_scope_gap(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        manager = MemoryManager(stores=[store])
        Agent(name="A", memory_manager=manager)
        """,
    )
    memory = only_memory(snapshot)
    assert memory.name == "manager" and memory.scope is None
    assert f"{memory.id}.scope" in gaps(snapshot)
    assert edges(snapshot, EdgeKind.READS_MEMORY) == {("A", "manager")}


def test_a_session_manager_of_a_swarm_is_read_by_every_member(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        a = Agent(name="A")
        b = Agent(name="B")
        Swarm([a, b], session_manager=FileSessionManager(session_id="team"))
        """,
    )
    name = only_memory(snapshot).name
    assert edges(snapshot, EdgeKind.WRITES_MEMORY) == {("A", name), ("B", name)}


@pytest.mark.parametrize(
    "arguments",
    [
        "session_manager=make_session()",
        "plugins=[extra_plugin]",
        "**options",
    ],
)
def test_memory_that_is_not_understood_stays_a_gap(tmp_path: Path, arguments: str) -> None:
    snapshot = collect(tmp_path, f'Agent(name="A", {arguments})\nAgent(name="B")\n')
    ids = agent_ids(snapshot)
    found = gaps(snapshot)
    assert f"{ids['A']}.reads_memory" in found and f"{ids['A']}.writes_memory" in found
    assert f"{ids['B']}.reads_memory" not in found


def test_memory_set_after_creation_is_not_read(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        agent = Agent(name="A")
        agent.session_manager = make_session()
        """,
    )
    assert f"{agent_ids(snapshot)['A']}.reads_memory" in gaps(snapshot)


def mcp_servers(snapshot: Snapshot) -> dict[str, McpServer]:
    return {n.name: n for n in snapshot.nodes if isinstance(n, McpServer)}


def test_mcp_clients_give_transport_and_pinning_from_the_launcher(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        pinned = MCPClient(lambda: stdio_client(
            StdioServerParameters(command="uvx", args=["docs-mcp@1.2.0"])))
        floating = MCPClient(lambda: stdio_client(
            StdioServerParameters(command="npx", args=["-y", "docs-mcp"])))
        web = MCPClient(lambda: streamablehttp_client("https://example.test/mcp"))
        events = MCPClient(lambda: sse_client("https://example.test/sse"))
        by_url = MCPClient(url="https://example.test/mcp")
        custom = MCPClient(make_transport)
        """,
    )
    found = {name: (s.transport, s.version_pinned) for name, s in mcp_servers(snapshot).items()}
    assert found == {
        "pinned": (McpTransport.LOCAL_PROCESS, True),
        "floating": (McpTransport.LOCAL_PROCESS, False),
        "web": (McpTransport.REMOTE, None),
        "events": (McpTransport.REMOTE, None),
        "by_url": (McpTransport.REMOTE, None),
        "custom": (None, None),
    }


def test_an_agent_with_an_mcp_client_keeps_a_tools_gap_even_with_a_saved_list(
    tmp_path: Path,
) -> None:
    (tmp_path / "lists").mkdir()
    (tmp_path / "lists" / "docs.json").write_text(
        '{"tools": [{"name": "search_docs", "annotations": {"readOnlyHint": true}}]}'
    )
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text(
        HEADER + 'docs = MCPClient(lambda: stdio_client(StdioServerParameters(command="uvx",'
        ' args=["docs-mcp@1.2.0"])))\nAgent(name="A", tools=[docs])\n'
    )
    snapshot = ProjectCollector([source], mcp_tools=tmp_path / "lists").collect()
    assert f"{agent_ids(snapshot)['A']}.tools" in gaps(snapshot)
    assert ("A", "search_docs") in edges(snapshot, EdgeKind.CAN_INVOKE)


def test_values_of_the_source_are_not_kept(tmp_path: Path) -> None:
    canary = "CANARY-7f3a"
    snapshot = collect(
        tmp_path,
        f"""
        docs = MCPClient(lambda: stdio_client(StdioServerParameters(
            command="/{canary}/bin/uvx", args=["{canary}-pkg"], env={{"KEY": "{canary}"}})))
        web = MCPClient(lambda: streamablehttp_client("https://{canary}.example/mcp",
            headers={{"Authorization": "{canary}"}}))
        Agent(
            name="A",
            system_prompt="{canary} prompt",
            session_manager=S3SessionManager(
                session_id="{canary}-session", bucket="{canary}-bucket", prefix="{canary}-p"),
            tools=["{canary}-tool", docs, web],
        )
        Agent(
            name="B",
            session_manager=FileSessionManager(
                session_id="{canary}-id", storage_dir="/{canary}/sessions"),
            description="{canary} description",
        )
        """,
    )
    assert canary not in snapshot.model_dump_json()
