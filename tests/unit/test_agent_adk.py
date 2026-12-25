"""Tests for reading Google ADK in `collect project`.

Intent: the task that adds the ADK reader of docs/specs/agent-framework-readers.md (part adk). The
class and argument names were checked against google-adk 2.17.1.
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

CANARY = "CANARY-5d1e"
IMPORTS = """
from google.adk.agents import Agent, LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.apps import App
from google.adk.memory import (
    InMemoryMemoryService,
    VertexAiMemoryBankService,
    VertexAiRagMemoryService,
)
from google.adk.runners import Runner
from google.adk.sessions import DatabaseSessionService, InMemorySessionService
from google.adk.tools import AgentTool, FunctionTool, VertexAiSearchTool, google_search
from google.adk.tools import load_memory
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.adk.tools.mcp_tool import (
    MCPToolset,
    McpToolset,
    SseConnectionParams,
    StdioConnectionParams,
    StreamableHTTPConnectionParams,
)
from mcp import StdioServerParameters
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


def memory_of(snapshot: Snapshot) -> dict[str, AgentMemory]:
    return {m.name: m for m in snapshot.nodes if isinstance(m, AgentMemory)}


@pytest.mark.parametrize(
    "cls", ["Agent", "LlmAgent", "SequentialAgent", "ParallelAgent", "LoopAgent"]
)
def test_each_agent_class_is_an_agent_named_by_its_name_argument(tmp_path: Path, cls: str) -> None:
    snapshot = collect(tmp_path, f'worker = {cls}(name="Worker", instruction="{CANARY}")\n')
    assert agents(snapshot) == {"Worker"}


def test_a_file_of_google_adk_is_read_and_is_not_a_framework_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'a = Agent(name="A")\n')
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]


def test_a_file_that_imports_only_another_google_package_is_not_read(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, "client = genai.Client()\n", "from google import genai\n")
    assert agents(snapshot) == set()
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".frameworks")]


def test_agents_are_read_through_a_module_name(tmp_path: Path) -> None:
    source = """
    root = adk.agents.Agent(name="Root", tools=[adk.tools.google_search])
    other = agents.LlmAgent(name="Other")
    """
    snapshot = collect(tmp_path, source, "from google import adk\nfrom google.adk import agents\n")
    assert agents(snapshot) == {"Root", "Other"}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == {("Root", "google_search")}


def test_tools_have_the_origin_of_where_they_are_defined(tmp_path: Path) -> None:
    source = """
    from warehouse import LabelPrinter

    def refund(order_id: str) -> str:
        return order_id

    def audit(order_id: str) -> str:
        return order_id

    class Notifier:
        pass

    helper = Agent(name="Helper", tools=[refund, audit])
    wrapped = Agent(name="Wrapped", tools=[FunctionTool(func=refund)])
    other = Agent(
        name="Other",
        tools=[
            google_search,
            VertexAiSearchTool(data_store_id="projects/p/dataStores/d"),
            Notifier(),
            LabelPrinter(),
        ],
    )
    """
    snapshot = collect(tmp_path, source)
    origins = {node.name: node.origin for node in snapshot.nodes if isinstance(node, Tool)}
    assert origins == {
        "refund": ToolOrigin.APPLICATION,
        "audit": ToolOrigin.APPLICATION,
        "google_search": ToolOrigin.PLATFORM,
        "VertexAiSearchTool": ToolOrigin.PLATFORM,
        "Notifier": ToolOrigin.APPLICATION,
        "LabelPrinter": None,
    }
    # A function and the FunctionTool that wraps it are one tool.
    assert edges(snapshot, EdgeKind.CAN_INVOKE) >= {("Helper", "refund"), ("Wrapped", "refund")}


def test_a_function_that_no_agent_lists_is_not_a_tool(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'def helper() -> None:\n    pass\n\na = Agent(name="A")\n')
    assert not [node for node in snapshot.nodes if isinstance(node, Tool)]


def test_a_tool_list_that_is_not_understood_is_a_gap_on_the_agent(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'a = Agent(name="A", tools=make_tools())\n')
    assert "A.tools" in gaps(snapshot)


def test_sub_agents_and_agent_tools_are_delegation(tmp_path: Path) -> None:
    source = """
    leaf = Agent(name="Leaf")
    helper = Agent(name="Helper")
    pipeline = SequentialAgent(name="Pipeline", sub_agents=[leaf])
    root = Agent(name="Root", sub_agents=[pipeline], tools=[AgentTool(agent=helper)])
    """
    snapshot = collect(tmp_path, source)
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        ("Pipeline", "Leaf"),
        ("Root", "Pipeline"),
        ("Root", "Helper"),
    }
    assert not [scope for scope in gaps(snapshot) if scope.endswith(".delegates_to")]


def test_sub_agents_that_are_not_written_out_are_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'root = Agent(name="Root", sub_agents=build())\n')
    assert "Root.delegates_to" in gaps(snapshot)


def test_sub_agents_added_after_creation_are_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, 'root = Agent(name="Root")\nroot.sub_agents.append(root)\n')
    assert "Root.delegates_to" in gaps(snapshot)


@pytest.mark.parametrize(
    ("params", "transport", "pinned"),
    [
        (
            'StdioConnectionParams(server_params=StdioServerParameters(command="npx", '
            'args=["-y", "@acme/orders-mcp@3.1.0"]))',
            McpTransport.LOCAL_PROCESS,
            True,
        ),
        (
            'StdioConnectionParams(server_params=StdioServerParameters(command="uvx", '
            'args=["acme-notes-mcp"]))',
            McpTransport.LOCAL_PROCESS,
            False,
        ),
        (
            'StdioServerParameters(command="npx", args=["-y", "@acme/orders-mcp@3.1.0"])',
            McpTransport.LOCAL_PROCESS,
            True,
        ),
        (
            'StdioConnectionParams(server_params=StdioServerParameters(command="./serve"))',
            McpTransport.LOCAL_PROCESS,
            None,
        ),
        ('StreamableHTTPConnectionParams(url="https://x.example/mcp")', McpTransport.REMOTE, None),
        ('SseConnectionParams(url="https://x.example/sse")', McpTransport.REMOTE, None),
        ("connection_for_environment()", None, None),
    ],
)
@pytest.mark.parametrize("toolset", ["McpToolset", "MCPToolset"])
def test_mcp_toolset_states_transport_and_pin_from_its_connection_params(
    tmp_path: Path,
    toolset: str,
    params: str,
    transport: McpTransport | None,
    pinned: bool | None,
) -> None:
    source = f"""
    server = {toolset}(connection_params={params})
    a = Agent(name="A", tools=[server])
    """
    snapshot = collect(tmp_path, source)
    (server,) = [node for node in snapshot.nodes if isinstance(node, McpServer)]
    assert (server.name, server.transport, server.version_pinned) == ("server", transport, pinned)
    # The tools of the server are not read, so the agent's tools are a gap.
    assert "A.tools" in gaps(snapshot)


RUNNER = """
helper = Agent(name="Helper")
leaf = Agent(name="Leaf", tools=[PreloadMemoryTool()])
root = Agent(
    name="Root",
    tools=[load_memory, AgentTool(agent=helper)],
    sub_agents=[leaf],
)
bystander = Agent(name="Bystander", tools=[load_memory])
memory_service = VertexAiMemoryBankService()
sessions = InMemorySessionService()
runner = Runner(
    agent=root, app_name="x", session_service=sessions, memory_service=memory_service
)
"""
SAVE = """
async def save(session):
    await memory_service.add_session_to_memory(session)
"""


@pytest.mark.parametrize(
    "service", ["InMemoryMemoryService", "VertexAiMemoryBankService", "VertexAiRagMemoryService"]
)
def test_a_memory_service_is_memory_of_the_user_scope(tmp_path: Path, service: str) -> None:
    snapshot = collect(tmp_path, f"memory_service = {service}()\n")
    assert memory_of(snapshot)["memory_service"].scope is MemoryScope.USER
    assert not [gap for gap in snapshot.gaps if gap.scope.endswith(".scope")]


@pytest.mark.parametrize("service", ["InMemorySessionService", "DatabaseSessionService"])
def test_a_session_service_has_a_scope_gap_that_names_the_state_prefixes(
    tmp_path: Path, service: str
) -> None:
    snapshot = collect(tmp_path, f"sessions = {service}()\n")
    assert memory_of(snapshot)["sessions"].scope is None
    (gap,) = [gap for gap in snapshot.gaps if gap.scope.endswith("sessions.scope")]
    assert "user:" in gap.reason and "app:" in gap.reason


def test_agents_with_a_memory_tool_read_the_memory_service_of_their_runner(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, RUNNER)
    reads = {s for s, t in edges(snapshot, EdgeKind.READS_MEMORY) if t == "memory_service"}
    # Bystander has the tool, but no runner gives it a memory service.
    assert reads == {"Root", "Leaf"}


def test_the_runner_writes_memory_only_where_the_code_adds_a_session_to_it(tmp_path: Path) -> None:
    without = collect(tmp_path, RUNNER)
    written = {s for s, t in edges(without, EdgeKind.WRITES_MEMORY) if t == "memory_service"}
    assert written == set()
    assert {"Root.writes_memory", "Leaf.writes_memory", "Helper.writes_memory"} <= gaps(without)

    snapshot = collect(tmp_path, RUNNER + SAVE)
    written = {s for s, t in edges(snapshot, EdgeKind.WRITES_MEMORY) if t == "memory_service"}
    assert written == {"Root", "Leaf", "Helper"}
    assert "Root.writes_memory" not in gaps(snapshot)


def test_a_write_on_another_memory_service_does_not_count(tmp_path: Path) -> None:
    other = (
        "\nother = InMemoryMemoryService()\n\n"
        "async def save(session):\n    await other.add_session_to_memory(session)\n"
    )
    snapshot = collect(tmp_path, RUNNER + other)
    assert "Root.writes_memory" in gaps(snapshot)


def test_a_write_through_a_callback_context_counts_for_the_services_of_the_file(
    tmp_path: Path,
) -> None:
    save = (
        "\nasync def save(callback_context):\n    await callback_context.add_session_to_memory()\n"
    )
    snapshot = collect(tmp_path, RUNNER + save)
    assert ("Root", "memory_service") in edges(snapshot, EdgeKind.WRITES_MEMORY)


def test_the_session_service_is_used_by_the_agents_of_the_runner_but_not_by_agent_tools(
    tmp_path: Path,
) -> None:
    snapshot = collect(tmp_path, RUNNER)
    for kind in (EdgeKind.READS_MEMORY, EdgeKind.WRITES_MEMORY):
        # An agent used as a tool runs with a session service of its own.
        assert {s for s, t in edges(snapshot, kind) if t == "sessions"} == {"Root", "Leaf"}
    assert "Root.reads_memory" not in gaps(snapshot)
    assert "Bystander.reads_memory" in gaps(snapshot)


def test_an_agent_used_as_a_tool_writes_the_memory_service_of_its_caller(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, RUNNER + SAVE)
    assert ("Helper", "memory_service") in edges(snapshot, EdgeKind.WRITES_MEMORY)
    assert ("Helper", "memory_service") not in edges(snapshot, EdgeKind.READS_MEMORY)
    assert "Helper.reads_memory" in gaps(snapshot)


def test_a_function_of_the_project_may_search_memory_so_the_agent_keeps_a_read_gap(
    tmp_path: Path,
) -> None:
    source = """
    def lookup(tool_context, query: str) -> str:
        return query

    plain = Agent(name="Plain", tools=[google_search])
    custom = Agent(name="Custom", tools=[lookup], sub_agents=[plain])
    service = InMemoryMemoryService()
    runner = Runner(
        agent=custom, app_name="x", session_service=InMemorySessionService(),
        memory_service=service,
    )
    """
    reported = gaps(collect(tmp_path, source))
    assert "Custom.reads_memory" in reported
    assert "Plain.reads_memory" not in reported


def test_a_runner_made_from_an_app_reads_the_root_agent_of_the_app(tmp_path: Path) -> None:
    source = """
    root = Agent(name="Root", tools=[load_memory])
    app = App(name="x", root_agent=root)
    service = InMemoryMemoryService()
    runner = Runner(app=app, session_service=InMemorySessionService(), memory_service=service)
    """
    snapshot = collect(tmp_path, source)
    assert ("Root", "service") in edges(snapshot, EdgeKind.READS_MEMORY)


def test_a_runner_whose_agent_is_not_read_keeps_the_memory_gaps_of_every_agent(
    tmp_path: Path,
) -> None:
    source = """
    root = Agent(name="Root")

    def make(agent):
        return Runner(agent=agent, app_name="x", session_service=InMemorySessionService())

    solo = Runner(agent=root, app_name="x", session_service=InMemorySessionService())
    """
    assert {"Root.reads_memory", "Root.writes_memory"} <= gaps(collect(tmp_path, source))


def test_a_runner_with_a_known_agent_clears_the_memory_gaps_of_that_agent(tmp_path: Path) -> None:
    source = """
    root = Agent(name="Root")
    solo = Runner(agent=root, app_name="x", session_service=InMemorySessionService())
    """
    assert not {"Root.reads_memory", "Root.writes_memory"} & gaps(collect(tmp_path, source))


def test_a_memory_service_that_is_not_understood_keeps_the_gaps_of_the_agents(
    tmp_path: Path,
) -> None:
    source = """
    root = Agent(name="Root", tools=[load_memory])
    runner = Runner(
        agent=root, app_name="x", session_service=InMemorySessionService(),
        memory_service=FirestoreMemoryService(),
    )
    """
    assert {"Root.reads_memory", "Root.writes_memory"} <= gaps(collect(tmp_path, source))


def test_a_memory_service_imported_from_another_file_of_the_run_is_resolved(
    tmp_path: Path,
) -> None:
    (tmp_path / "services.py").write_text(
        "from google.adk.memory import VertexAiMemoryBankService\n"
        "memory_service = VertexAiMemoryBankService()\n"
    )
    source = """
    from services import memory_service

    root = Agent(name="Root", tools=[load_memory])
    runner = Runner(
        agent=root, app_name="x", session_service=InMemorySessionService(),
        memory_service=memory_service,
    )
    """
    snapshot = collect(tmp_path, source)
    assert ("Root", "memory_service") in edges(snapshot, EdgeKind.READS_MEMORY)
    assert [m.name for m in memory_of(snapshot).values()].count("memory_service") == 1


def test_the_snapshot_keeps_only_names(tmp_path: Path) -> None:
    source = f"""
    def charge(card: str) -> str:
        '''{CANARY} docstring'''
        return card

    orders = McpToolset(
        connection_params=StdioConnectionParams(
            server_params=StdioServerParameters(
                command="/opt/{CANARY}/serve", args=["--token", "{CANARY}-arg"],
                env={{"KEY": "{CANARY}-env"}},
            ),
            timeout=5.0,
        ),
    )
    remote = McpToolset(
        connection_params=SseConnectionParams(
            url="https://{CANARY}.example/sse", headers={{"Authorization": "{CANARY}-h"}}
        ),
    )
    helper = Agent(name="Helper", description="{CANARY} description")
    root = Agent(
        name="Root",
        model="{CANARY}-model",
        instruction="Reach {CANARY} at {CANARY}@example.com",
        description="{CANARY}",
        tools=[
            charge,
            orders,
            remote,
            VertexAiSearchTool(data_store_id="projects/{CANARY}/dataStores/{CANARY}"),
            AgentTool(agent=helper),
        ],
        output_key="{CANARY}-key",
    )
    memory = VertexAiMemoryBankService(
        project="{CANARY}", location="{CANARY}", agent_engine_id="{CANARY}"
    )
    rag = VertexAiRagMemoryService(rag_corpus="projects/{CANARY}/ragCorpora/{CANARY}")
    sessions = DatabaseSessionService(db_url="postgresql://{CANARY}:{CANARY}@{CANARY}/db")
    runner = Runner(
        agent=root, app_name="{CANARY}", session_service=sessions, memory_service=memory
    )

    async def save(session):
        await memory.add_session_to_memory(session)
        await runner.session_service.create_session(
            app_name="{CANARY}", user_id="{CANARY}-user", session_id="{CANARY}-session"
        )
    """
    assert CANARY not in collect(tmp_path, source).model_dump_json()
