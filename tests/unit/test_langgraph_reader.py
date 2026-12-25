"""Tests for reading LangChain and LangGraph in `collect project`.

Intent: the task for part langgraph of docs/specs/agent-framework-readers.md (agents, tools,
delegation, memory and the MCP client of LangGraph and LangChain).
"""

import json
import textwrap
from pathlib import Path

import pytest

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import AgentMemory, McpServer, McpTransport, Tool, ToolOrigin
from wardscape.model.snapshot import Snapshot

IMPORTS = """
from langchain.agents import create_agent
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
"""


def collect(directory: Path) -> Snapshot:
    return ProjectCollector([directory]).collect()


def write(directory: Path, source: str, name: str = "app.py") -> None:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))


def project(directory: Path, source: str) -> Snapshot:
    write(directory, textwrap.dedent(IMPORTS) + textwrap.dedent(source))
    return collect(directory)


def pairs(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in snapshot.edges if e.kind is kind}


def gaps(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def names(snapshot: Snapshot, kind: str) -> set[str]:
    return {n.name for n in snapshot.nodes if n.id.startswith(f"{kind}/")}


def test_agents_are_named_by_name_or_binding_and_tools_have_an_origin(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        from acme_search import SearchTool

        @tool
        def lookup(order_id: str) -> str:
            return order_id

        class LocalTool:
            pass

        def plain(order_id: str) -> str:
            return order_id

        orders = create_agent(
            "openai:gpt-5",
            tools=[lookup, LocalTool(), plain, SearchTool(), {"type": "web_search_preview"}],
            name="order-desk",
        )
        refunder = create_react_agent("openai:gpt-5", [lookup])
        """,
    )
    scope = tmp_path.name
    assert names(snapshot, "agent") == {"order-desk", "refunder"}
    tools = {n.name: n for n in snapshot.nodes if isinstance(n, Tool)}
    assert {name: tool.origin for name, tool in tools.items()} == {
        "lookup": ToolOrigin.APPLICATION,
        "LocalTool": ToolOrigin.APPLICATION,
        "plain": ToolOrigin.APPLICATION,
        "SearchTool": None,
        "web_search_preview": ToolOrigin.PLATFORM,
    }
    desk = f"agent/{scope}/order-desk"
    assert {t for s, t in pairs(snapshot, EdgeKind.CAN_INVOKE) if s == desk} == {
        f"tool/{scope}/{name}" for name in tools
    }
    assert pairs(snapshot, EdgeKind.CAN_INVOKE) >= {
        (f"agent/{scope}/refunder", f"tool/{scope}/lookup")
    }
    assert not [scope_ for scope_ in gaps(snapshot) if scope_.endswith("order-desk.tools")]


@pytest.mark.parametrize(
    "tools",
    [
        "ToolNode([lookup])",
        "await client.get_tools()",
        "[*extra_tools]",
        "[StructuredTool.from_function(lookup)]",
        "[{'type': 'function', 'function': {'name': 'x'}}]",
    ],
)
def test_tools_that_are_not_written_out_are_a_gap(tmp_path: Path, tools: str) -> None:
    snapshot = project(
        tmp_path,
        f"""
        from langgraph.prebuilt import ToolNode
        from langchain_core.tools import StructuredTool

        @tool
        def lookup(order_id: str) -> str:
            return order_id

        async def build(client, extra_tools):
            return create_agent("openai:gpt-5", tools={tools}, name="a")
        """,
    )
    assert f"agent/{tmp_path.name}/a.tools" in gaps(snapshot)


def test_middleware_may_add_tools_so_it_is_a_gap_unless_it_is_empty(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        from langchain.agents.middleware import TodoListMiddleware

        plain = create_agent("openai:gpt-5", tools=[], name="plain", middleware=[])
        extended = create_agent(
            "openai:gpt-5", tools=[], name="extended", middleware=[TodoListMiddleware()]
        )
        """,
    )
    reported = gaps(snapshot)
    assert f"agent/{tmp_path.name}/extended.tools" in reported
    assert f"agent/{tmp_path.name}/plain.tools" not in reported


def test_a_supervisor_delegates_to_each_listed_agent(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph_supervisor import create_supervisor

        research = create_react_agent("openai:gpt-5", [], name="research_expert")
        math = create_react_agent("openai:gpt-5", [], name="math_expert")
        workflow = create_supervisor([research, math], model="openai:gpt-5")
        renamed = create_supervisor(agents=[math], model="openai:gpt-5", supervisor_name="boss")
        """,
    )
    scope = tmp_path.name
    assert pairs(snapshot, EdgeKind.DELEGATES_TO) == {
        (f"agent/{scope}/supervisor", f"agent/{scope}/research_expert"),
        (f"agent/{scope}/supervisor", f"agent/{scope}/math_expert"),
        (f"agent/{scope}/boss", f"agent/{scope}/math_expert"),
    }
    assert not [s for s in gaps(snapshot) if s.endswith(".delegates_to")]


def test_a_supervisor_list_that_is_not_read_is_a_gap_on_the_supervisor(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph_supervisor import create_supervisor

        research = create_react_agent("openai:gpt-5", [], name="research_expert")
        boss = create_supervisor([research, *others()], model="openai:gpt-5")
        """,
    )
    assert f"agent/{tmp_path.name}/supervisor.delegates_to" in gaps(snapshot)


SWARM = """
from langgraph_swarm import create_handoff_tool, create_swarm

alice = create_agent(
    "openai:gpt-5", [create_handoff_tool(agent_name="{target}")], name="Alice"
)
bob = create_agent("openai:gpt-5", [], name="Bob")
swarm = create_swarm([alice, bob], default_active_agent="Alice")
"""


def test_a_handoff_tool_delegates_to_the_named_agent_and_is_not_a_tool(tmp_path: Path) -> None:
    snapshot = project(tmp_path, SWARM.format(target="Bob"))
    scope = tmp_path.name
    assert pairs(snapshot, EdgeKind.DELEGATES_TO) == {
        (f"agent/{scope}/Alice", f"agent/{scope}/Bob")
    }
    assert not names(snapshot, "tool")
    assert not [s for s in gaps(snapshot) if s.endswith(".delegates_to")]


@pytest.mark.parametrize("target", ["Nobody", "alice-or-bob"])
def test_a_handoff_to_an_agent_that_is_not_in_the_swarm_is_a_gap(
    tmp_path: Path, target: str
) -> None:
    snapshot = project(tmp_path, SWARM.format(target=target))
    assert not pairs(snapshot, EdgeKind.DELEGATES_TO)
    assert f"agent/{tmp_path.name}/Alice.delegates_to" in gaps(snapshot)


def test_a_handoff_to_two_agents_of_one_name_is_a_gap(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        SWARM.format(target="Bob") + 'twin = create_agent("openai:gpt-5", [], name="Bob")\n'
        "second = create_swarm([alice, bob, twin], default_active_agent='Alice')\n",
    )
    assert f"agent/{tmp_path.name}/Alice.delegates_to" in gaps(snapshot)


def test_an_agent_that_is_a_node_of_a_hand_built_graph_keeps_a_delegation_gap(
    tmp_path: Path,
) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph.graph import StateGraph

        worker = create_agent("openai:gpt-5", [], name="worker")
        builder = StateGraph(dict)
        builder.add_node("work", worker)
        """,
    )
    reported = gaps(snapshot)
    assert f"agent/{tmp_path.name}/worker.delegates_to" in reported
    reason = reported[f"app/{tmp_path.name}.frameworks"]
    assert "StateGraph" in reason and "app.py" in reason


def test_a_file_that_only_uses_langchain_without_building_anything_is_no_gap(
    tmp_path: Path,
) -> None:
    write(tmp_path, "from langchain.messages import HumanMessage\nask = HumanMessage('hi')\n")
    assert not [s for s in gaps(collect(tmp_path)) if s.endswith(".frameworks")]


CHECKPOINTERS = [
    ("langgraph.checkpoint.memory", "InMemorySaver", "InMemorySaver()"),
    ("langgraph.checkpoint.memory", "MemorySaver", "MemorySaver()"),
    ("langgraph.checkpoint.sqlite", "SqliteSaver", "SqliteSaver(connection)"),
    ("langgraph.checkpoint.postgres", "PostgresSaver", "PostgresSaver(pool)"),
    ("langgraph.checkpoint.redis", "RedisSaver", "RedisSaver(client)"),
    ("langgraph.checkpoint.sqlite.aio", "AsyncSqliteSaver", "AsyncSqliteSaver(connection)"),
    ("langgraph.store.memory", "InMemoryStore", "InMemoryStore()"),
    ("langgraph.store.postgres", "PostgresStore", "PostgresStore(pool)"),
    ("langgraph.store.redis", "RedisStore", "RedisStore(client)"),
]


@pytest.mark.parametrize(("module", "kind", "construction"), CHECKPOINTERS)
def test_a_checkpointer_or_store_is_memory_that_its_agent_reads_and_writes(
    tmp_path: Path, module: str, kind: str, construction: str
) -> None:
    argument = "store" if kind.endswith("Store") else "checkpointer"
    snapshot = project(
        tmp_path,
        f"""
        from {module} import {kind}

        saver = {construction}
        helper = create_agent("openai:gpt-5", [], name="helper", {argument}=saver)
        """,
    )
    (memory,) = (n for n in snapshot.nodes if isinstance(n, AgentMemory))
    agent = f"agent/{tmp_path.name}/helper"
    assert memory.name == "saver"
    assert pairs(snapshot, EdgeKind.READS_MEMORY) == {(agent, memory.id)}
    assert pairs(snapshot, EdgeKind.WRITES_MEMORY) == {(agent, memory.id)}
    reported = gaps(snapshot)
    # thread_id and the namespace of the store are chosen at invoke time.
    assert memory.scope is None and f"{memory.id}.scope" in reported
    assert f"{agent}.reads_memory" not in reported
    assert f"{agent}.writes_memory" not in reported


def test_a_saver_made_by_from_conn_string_in_a_with_block_is_memory(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph.checkpoint.postgres import PostgresSaver

        with PostgresSaver.from_conn_string("postgresql://localhost/db") as saver:
            agent = create_agent("openai:gpt-5", [], name="a", checkpointer=saver)
        """,
    )
    (memory,) = (n for n in snapshot.nodes if isinstance(n, AgentMemory))
    assert memory.name == "saver"
    assert pairs(snapshot, EdgeKind.READS_MEMORY) == {(f"agent/{tmp_path.name}/a", memory.id)}


def test_an_agent_without_a_checkpointer_has_no_memory_and_no_gap(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        a = create_agent("openai:gpt-5", [], name="a")
        b = create_agent("openai:gpt-5", [], name="b", checkpointer=None)
        """,
    )
    assert not [n for n in snapshot.nodes if isinstance(n, AgentMemory)]
    assert not [s for s in gaps(snapshot) if s.endswith("_memory")]


def test_one_checkpointer_of_a_compiled_supervisor_serves_the_supervisor_and_its_agents(
    tmp_path: Path,
) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph.checkpoint.memory import InMemorySaver
        from langgraph_supervisor import create_supervisor

        research = create_react_agent("openai:gpt-5", [], name="research")
        outside = create_react_agent("openai:gpt-5", [], name="outside")
        checkpointer = InMemorySaver()
        app = create_supervisor([research], model="openai:gpt-5").compile(
            checkpointer=checkpointer
        )
        """,
    )
    scope = tmp_path.name
    (memory,) = (n for n in snapshot.nodes if isinstance(n, AgentMemory))
    assert {s for s, _ in pairs(snapshot, EdgeKind.READS_MEMORY)} == {
        f"agent/{scope}/supervisor",
        f"agent/{scope}/research",
    }
    assert pairs(snapshot, EdgeKind.READS_MEMORY) == pairs(snapshot, EdgeKind.WRITES_MEMORY)
    assert memory.id.endswith("checkpointer")


def test_a_compile_that_the_reader_cannot_follow_gives_every_agent_its_memory_gaps(
    tmp_path: Path,
) -> None:
    snapshot = project(
        tmp_path,
        """
        from langgraph.checkpoint.memory import InMemorySaver

        a = create_agent("openai:gpt-5", [], name="a")

        def finish(builder):
            return builder.compile(checkpointer=InMemorySaver())
        """,
    )
    assert f"agent/{tmp_path.name}/a.reads_memory" in gaps(snapshot)


def test_a_checkpointer_that_is_not_written_out_keeps_the_gaps_of_its_agent(
    tmp_path: Path,
) -> None:
    snapshot = project(
        tmp_path,
        """
        def build(saver):
            return create_agent("openai:gpt-5", [], name="a", checkpointer=saver)
        """,
    )
    assert f"agent/{tmp_path.name}/a.reads_memory" in gaps(snapshot)


def test_a_compile_that_is_not_langgraph_changes_nothing(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        """
        import re

        a = create_agent("openai:gpt-5", [], name="a")
        pattern = re.compile("x", flags=re.I)
        """,
    )
    assert not [s for s in gaps(snapshot) if s.endswith("_memory")]


def test_a_graph_compiled_in_another_file_gives_its_memory_to_an_imported_agent(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        """
        from langchain.agents import create_agent

        billing = create_agent("openai:gpt-5", [], name="billing")
        """,
        "team/agents.py",
    )
    write(
        tmp_path,
        """
        from langgraph.checkpoint.memory import InMemorySaver
        from langgraph_supervisor import create_supervisor
        from .agents import billing

        app = create_supervisor([billing], model="openai:gpt-5").compile(
            checkpointer=InMemorySaver()
        )
        """,
        "team/main.py",
    )
    snapshot = collect(tmp_path)
    scope = tmp_path.name
    assert (f"agent/{scope}/supervisor", f"agent/{scope}/billing") in pairs(
        snapshot, EdgeKind.DELEGATES_TO
    )
    assert f"agent/{scope}/billing.reads_memory" not in gaps(snapshot)


CLIENT = """
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({connections})
"""


def servers(snapshot: Snapshot) -> dict[str, McpServer]:
    return {n.name: n for n in snapshot.nodes if isinstance(n, McpServer)}


@pytest.mark.parametrize(
    ("connection", "transport", "pinned"),
    [
        (
            '{"transport": "stdio", "command": "npx", "args": ["-y", "@acme/ledger@1.2.0"]}',
            McpTransport.LOCAL_PROCESS,
            True,
        ),
        (
            '{"transport": "stdio", "command": "npx", "args": ["-y", "@acme/ledger"]}',
            McpTransport.LOCAL_PROCESS,
            False,
        ),
        ('{"transport": "stdio", "command": "./run.sh"}', McpTransport.LOCAL_PROCESS, None),
        ('{"transport": "sse", "url": "https://mcp.example.com/sse"}', McpTransport.REMOTE, None),
        (
            '{"transport": "streamable_http", "url": "https://mcp.example.com/mcp"}',
            McpTransport.REMOTE,
            None,
        ),
        ('{"transport": "websocket", "url": "wss://mcp.example.com"}', McpTransport.REMOTE, None),
        ("{'url': 'https://mcp.example.com/mcp'}", None, None),
        ("config", None, None),
    ],
)
def test_a_client_gives_one_server_per_key_with_transport_and_pinning_as_for_mcp_json(
    tmp_path: Path, connection: str, transport: McpTransport | None, pinned: bool | None
) -> None:
    write(
        tmp_path,
        "config = {}\n" + CLIENT.format(connections='{"ledger": ' + connection + "}"),
    )
    server = servers(collect(tmp_path))["ledger"]
    assert (server.transport, server.version_pinned) == (transport, pinned)


def test_a_client_with_servers_that_are_not_written_out_is_a_gap(tmp_path: Path) -> None:
    write(
        tmp_path,
        "from langchain_mcp_adapters.client import MultiServerMCPClient\n"
        "def make(connections):\n    return MultiServerMCPClient(connections)\n",
    )
    snapshot = collect(tmp_path)
    assert "MultiServerMCPClient" in gaps(snapshot)[f"app/{tmp_path.name}.frameworks"]


def test_an_agent_with_tools_from_get_tools_keeps_its_tools_gap(tmp_path: Path) -> None:
    snapshot = project(
        tmp_path,
        CLIENT.format(connections='{"ledger": {"transport": "stdio", "command": "ledger"}}')
        + textwrap.dedent(
            """
            async def build():
                tools = await client.get_tools()
                return create_agent("openai:gpt-5", tools, name="a")
            """
        ),
    )
    reported = gaps(snapshot)
    assert f"agent/{tmp_path.name}/a.tools" in reported
    assert f"mcp/{tmp_path.name}/ledger.provides" in reported


CANARY = "CANARY-7d3f"


def test_the_snapshot_keeps_no_value_of_the_source(tmp_path: Path) -> None:
    write(
        tmp_path,
        f"""
        from langchain.agents import create_agent
        from langchain_core.tools import tool
        from langchain_mcp_adapters.client import MultiServerMCPClient
        from langgraph.checkpoint.postgres import PostgresSaver
        from langgraph.store.memory import InMemoryStore
        from langgraph_supervisor import create_supervisor
        from langgraph_swarm import create_handoff_tool

        @tool(description="{CANARY}-description")
        def lookup(order_id: str) -> str:
            '''{CANARY}-docstring'''
            return "{CANARY}-value"

        client = MultiServerMCPClient(
            {{
                "ledger": {{
                    "transport": "stdio",
                    "command": "{CANARY}-command",
                    "args": ["--token", "{CANARY}-arg", "--db", "/{CANARY}/path"],
                    "env": {{"KEY": "{CANARY}-secret"}},
                }},
                "remote": {{
                    "transport": "streamable_http",
                    "url": "https://{CANARY}.example.com/mcp",
                    "headers": {{"Authorization": "Bearer {CANARY}-bearer"}},
                }},
            }}
        )
        saver = PostgresSaver.from_conn_string("postgresql://user:{CANARY}-pw@host/{CANARY}-db")
        store = InMemoryStore(index={{"embed": "{CANARY}-model"}})
        orders = create_agent(
            "openai:gpt-5",
            tools=[
                lookup,
                {{"type": "web_search_preview", "user_location": "{CANARY}-city"}},
                create_handoff_tool(agent_name="{CANARY}-target", description="{CANARY}-text"),
            ],
            system_prompt="{CANARY}-prompt",
            checkpointer=saver,
            store=store,
            name="orders",
        )
        boss = create_supervisor(
            [orders], model="openai:gpt-5", prompt="{CANARY}-supervisor"
        ).compile(checkpointer=saver)
        config = {{"configurable": {{"thread_id": "{CANARY}-thread"}}}}
        orders.invoke({{"messages": "{CANARY}-question"}}, config)
        """,
    )
    snapshot = collect(tmp_path)
    assert json.dumps(snapshot.model_dump(mode="json")).count(CANARY) == 0
    assert servers(snapshot).keys() == {"ledger", "remote"}
