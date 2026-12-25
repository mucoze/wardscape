"""Tests for the Claude Agent SDK reader of `collect project`.

Intent: part claude-sdk of docs/specs/agent-framework-readers.md, as the task states it: agents,
tools, MCP servers, subagents and the stored conversation, and no value kept from a file. Names
were checked against claude-agent-sdk 0.2.205.
"""

import json
import textwrap
from pathlib import Path

import pytest

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    AgentMemory,
    McpServer,
    McpTransport,
    Node,
    Tool,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-5d70"
IMPORT = (
    "from claude_agent_sdk import ClaudeAgentOptions, AgentDefinition, tool, "
    "create_sdk_mcp_server, query, ClaudeSDKClient\n"
)


def collect(directory: Path, source: str, name: str = "app.py") -> Snapshot:
    (directory / name).write_text(IMPORT + textwrap.dedent(source))
    return ProjectCollector([directory]).collect()


def nodes(snapshot: Snapshot) -> dict[str, Node]:
    return {node.id: node for node in snapshot.nodes}


def pairs(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in snapshot.edges if e.kind is kind}


def gaps(snapshot: Snapshot) -> set[str]:
    return {gap.scope for gap in snapshot.gaps}


def invoked(snapshot: Snapshot, agent: str) -> set[str]:
    found = nodes(snapshot)
    return {
        found[t].name for s, t in pairs(snapshot, EdgeKind.CAN_INVOKE) if s.endswith(f"/{agent}")
    }


def test_each_options_call_is_an_agent_named_by_its_binding(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        """
        triage = ClaudeAgentOptions(tools=[])
        helper = ClaudeAgentOptions(tools=[])

        async def go():
            async for _ in query(prompt="x", options=triage):
                pass
            async with ClaudeSDKClient(options=helper):
                pass
        """,
    )
    scope = snapshot.source.split(":")[1]
    assert {n.id for n in snapshot.nodes if n.kind == "agent"} == {
        f"agent/{scope}/triage",
        f"agent/{scope}/helper",
    }


def test_tools_and_allowed_tools_name_platform_tools_and_drop_rule_arguments(
    tmp_path: Path,
) -> None:
    snapshot = collect(
        tmp_path,
        f"""
        agent = ClaudeAgentOptions(
            tools=["Read", "Bash"],
            allowed_tools=["Read", "WebFetch", "Bash(git commit -m {CANARY}:*)"],
        )
        """,
    )
    assert invoked(snapshot, "agent") == {"Read", "Bash", "WebFetch"}
    tool_nodes = [n for n in snapshot.nodes if isinstance(n, Tool)]
    assert {n.origin for n in tool_nodes} == {ToolOrigin.PLATFORM}
    assert not any(g.endswith("agent.tools") for g in gaps(snapshot))
    assert CANARY not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    "arguments",
    [
        "",
        'allowed_tools=["Read"]',
        'tools={"type": "preset", "preset": "claude_code"}',
        "tools=names",
        'tools=["Read", name]',
        "tools=None",
    ],
)
def test_a_preset_or_no_literal_tool_list_keeps_a_tools_gap(tmp_path: Path, arguments: str) -> None:
    snapshot = collect(
        tmp_path, f"names = make()\nname = make()\nagent = ClaudeAgentOptions({arguments})\n"
    )
    assert any(g.endswith("agent.tools") for g in gaps(snapshot))


def test_an_empty_tool_list_is_no_tools_and_no_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, "agent = ClaudeAgentOptions(tools=[])")
    assert not any(g.endswith("agent.tools") for g in gaps(snapshot))
    assert invoked(snapshot, "agent") == set()


def test_a_literal_mcp_servers_dict_is_read_like_mcp_json(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        f"""
        agent = ClaudeAgentOptions(tools=[], mcp_servers={{
            "pinned": {{"command": "npx", "args": ["-y", "@acme/files@1.2.3", "{CANARY}"]}},
            "loose": {{"type": "stdio", "command": "uvx", "args": ["mcp-server-fetch"]}},
            "wiki": {{"type": "http", "url": "https://{CANARY}.example.com/mcp"}},
            "events": {{"type": "sse", "url": "https://events.example.com"}},
        }})
        """,
    )
    servers = {n.name: n for n in snapshot.nodes if isinstance(n, McpServer)}
    assert {name: (s.transport, s.version_pinned) for name, s in servers.items()} == {
        "pinned": (McpTransport.LOCAL_PROCESS, True),
        "loose": (McpTransport.LOCAL_PROCESS, False),
        "wiki": (McpTransport.REMOTE, None),
        "events": (McpTransport.REMOTE, None),
    }
    assert all(s.origin is None for s in servers.values())
    assert {g for g in gaps(snapshot) if g.endswith(".provides")} == {
        f"mcp/{snapshot.source.split(':')[1]}/{name}.provides" for name in servers
    }
    assert any(g.endswith("agent.tools") for g in gaps(snapshot))
    assert CANARY not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    "value", ["servers", '"/etc/mcp.json"', "{**servers}", '{"a": servers["a"]}']
)
def test_mcp_servers_that_are_not_written_out_keep_a_tools_gap(tmp_path: Path, value: str) -> None:
    snapshot = collect(
        tmp_path, f"servers = make()\nagent = ClaudeAgentOptions(tools=[], mcp_servers={value})"
    )
    assert any(g.endswith("agent.tools") for g in gaps(snapshot))


SDK_SERVER = """
@tool("lookup", "Read a record.", {"record_id": str})
async def lookup_record(args): return {}

@tool("erase", "Delete a record.", {"record_id": str})
async def erase_record(args): return {}

records = create_sdk_mcp_server(name="records", tools=[lookup_record, erase_record])
agent = ClaudeAgentOptions(
    tools=[],
    mcp_servers={"records": records},
    allowed_tools=["mcp__records__lookup"],
)
"""


def test_an_in_process_server_provides_its_listed_tools_and_states_them(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, SDK_SERVER)
    found = nodes(snapshot)
    scope = snapshot.source.split(":")[1]
    server = found[f"mcp/{scope}/records"]
    assert isinstance(server, McpServer)
    assert (server.transport, server.origin) == (McpTransport.IN_PROCESS, ToolOrigin.APPLICATION)
    provided = {found[t].name for s, t in pairs(snapshot, EdgeKind.PROVIDES) if s == server.id}
    # A tool is named by its decorator, which is how `mcp__records__lookup` names it.
    assert provided == {"lookup", "erase"}
    assert all(
        found[t].model_dump()["origin"] == "application"
        for _, t in pairs(snapshot, EdgeKind.PROVIDES)
    )
    assert invoked(snapshot, "agent") == {"lookup", "erase"}
    assert f"{server.id}.provides" not in gaps(snapshot)
    assert not any(g.endswith("agent.tools") for g in gaps(snapshot))


def test_an_in_process_server_with_a_tool_that_is_not_a_decorated_function_keeps_its_gap(
    tmp_path: Path,
) -> None:
    snapshot = collect(
        tmp_path,
        """
        records = create_sdk_mcp_server(name="records", tools=[build_tools()])
        agent = ClaudeAgentOptions(tools=[], mcp_servers={"records": records})
        """,
    )
    scope = snapshot.source.split(":")[1]
    assert f"mcp/{scope}/records.provides" in gaps(snapshot)
    assert any(g.endswith("agent.tools") for g in gaps(snapshot))


def test_a_server_defined_in_another_file_provides_its_tools_to_an_agent(tmp_path: Path) -> None:
    (tmp_path / "servers.py").write_text(
        IMPORT
        + textwrap.dedent(
            """
            @tool("lookup", "Read.", {})
            async def lookup_record(args): return {}

            records = create_sdk_mcp_server(name="records", tools=[lookup_record])
            """
        )
    )
    snapshot = collect(
        tmp_path,
        """
        from servers import records
        agent = ClaudeAgentOptions(tools=[], mcp_servers={"records": records})
        """,
    )
    assert invoked(snapshot, "agent") == {"lookup"}
    assert not any(g.endswith("agent.tools") for g in gaps(snapshot))


def test_a_tool_of_a_server_in_mcp_json_is_named_by_server_and_resolved(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"tickets": {"command": "npx", "args": ["tickets@1.0.0"]}}})
    )
    saved = tmp_path / "lists"
    saved.mkdir()
    (saved / "tickets.json").write_text(
        json.dumps({"tools": [{"name": "close", "annotations": {"readOnlyHint": False}}]})
    )
    (tmp_path / "app.py").write_text(
        IMPORT
        + 'known = ClaudeAgentOptions(tools=[], allowed_tools=["mcp__tickets__close"])\n'
        + 'lost = ClaudeAgentOptions(tools=[], allowed_tools=["mcp__nowhere__x"])\n'
    )
    snapshot = ProjectCollector([tmp_path], mcp_tools=saved).collect()
    assert invoked(snapshot, "known") == {"close"}
    assert not any(g.endswith("known.tools") for g in gaps(snapshot))
    assert any(g.endswith("lost.tools") for g in gaps(snapshot))


SUBAGENTS = """
agent = ClaudeAgentOptions(
    tools=["Read"],
    agents={
        "reviewer": AgentDefinition(description="d", prompt="p", tools=["Grep", "Read"]),
        "writer": AgentDefinition(description="d", prompt="p"),
    },
)
"""


def test_subagents_are_delegates_with_their_own_tools(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, SUBAGENTS)
    scope = snapshot.source.split(":")[1]
    assert pairs(snapshot, EdgeKind.DELEGATES_TO) == {
        (f"agent/{scope}/agent", f"agent/{scope}/reviewer"),
        (f"agent/{scope}/agent", f"agent/{scope}/writer"),
    }
    assert invoked(snapshot, "reviewer") == {"Grep", "Read"}
    assert invoked(snapshot, "agent") == {"Read"}
    # A subagent without a tool list takes those of its parent, which are not stated for it.
    assert f"agent/{scope}/writer.tools" in gaps(snapshot)
    assert f"agent/{scope}/reviewer.tools" not in gaps(snapshot)
    assert f"agent/{scope}/agent.delegates_to" not in gaps(snapshot)


@pytest.mark.parametrize(
    "value", ["roster", "{**roster}", '{"a": make()}', '{"a": {"prompt": "p"}}']
)
def test_subagents_that_are_not_written_out_keep_a_delegation_gap(
    tmp_path: Path, value: str
) -> None:
    snapshot = collect(
        tmp_path, f"roster = make()\nagent = ClaudeAgentOptions(tools=[], agents={value})"
    )
    assert any(g.endswith("agent.delegates_to") for g in gaps(snapshot))


def memory_of(snapshot: Snapshot) -> AgentMemory | None:
    found = [n for n in snapshot.nodes if isinstance(n, AgentMemory)]
    return found[0] if found else None


@pytest.mark.parametrize(
    "argument",
    ['resume="support-agent"', 'session_id="fixed"', "continue_conversation=True"],
)
def test_a_named_or_continued_conversation_is_shared_memory_read_and_written(
    tmp_path: Path, argument: str
) -> None:
    snapshot = collect(tmp_path, f"agent = ClaudeAgentOptions(tools=[], {argument})")
    memory = memory_of(snapshot)
    assert memory is not None and memory.scope == "shared"
    assert pairs(snapshot, EdgeKind.READS_MEMORY) == {
        (f"agent/{snapshot.source.split(':')[1]}/agent", memory.id)
    }
    assert pairs(snapshot, EdgeKind.WRITES_MEMORY) == pairs(snapshot, EdgeKind.READS_MEMORY)
    assert not any(g.endswith("agent.reads_memory") for g in gaps(snapshot))
    assert not any(g.endswith(".scope") for g in gaps(snapshot))


@pytest.mark.parametrize(
    "argument", ["resume=user_session", "session_id=make_id()", "continue_conversation=flag"]
)
def test_a_conversation_chosen_at_run_time_has_unknown_scope_and_a_gap(
    tmp_path: Path, argument: str
) -> None:
    snapshot = collect(
        tmp_path, f"user_session = flag = None\nagent = ClaudeAgentOptions(tools=[], {argument})"
    )
    memory = memory_of(snapshot)
    assert memory is not None and memory.scope is None
    assert f"{memory.id}.scope" in gaps(snapshot)


@pytest.mark.parametrize(
    "arguments",
    ["", "resume=None", "continue_conversation=False", "resume=None, continue_conversation=False"],
)
def test_options_without_a_conversation_have_no_memory_node_and_keep_their_gaps(
    tmp_path: Path, arguments: str
) -> None:
    snapshot = collect(tmp_path, f"agent = ClaudeAgentOptions(tools=[], {arguments})")
    assert memory_of(snapshot) is None
    assert any(g.endswith("agent.reads_memory") for g in gaps(snapshot))
    assert any(g.endswith("agent.writes_memory") for g in gaps(snapshot))


@pytest.mark.parametrize(
    "source",
    [
        'agent = ClaudeAgentOptions(tools=[], resume="a", **extra)',
        'agent = ClaudeAgentOptions(tools=[], resume="a")\nagent.tools = ["Bash"]',
        'agent = ClaudeAgentOptions(tools=[], resume="a")\nagent.mcp_servers = extra',
        'agent = ClaudeAgentOptions(tools=[], resume="a")\nagent.agents = extra',
    ],
)
def test_options_that_are_unpacked_or_changed_later_are_not_understood(
    tmp_path: Path, source: str
) -> None:
    snapshot = collect(tmp_path, "extra = {}\n" + source)
    reported = gaps(snapshot)
    assert any(g.endswith("agent.tools") for g in reported)
    assert any(g.endswith("agent.delegates_to") for g in reported)
    # The conversation is still a node, but the agent keeps its gaps: a run may change it.
    assert any(g.endswith("agent.reads_memory") for g in reported)


def test_a_project_of_this_framework_gives_no_framework_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, "agent = ClaudeAgentOptions(tools=[])")
    assert not any(g.endswith(".frameworks") for g in gaps(snapshot))


def test_the_snapshot_keeps_no_prompt_id_url_command_or_path(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path,
        f"""
        @tool("lookup", "{CANARY} description", {{"{CANARY}": str}})
        async def lookup_record(args):
            return "{CANARY}"

        records = create_sdk_mcp_server(name="records", version="{CANARY}", tools=[lookup_record])
        agent = ClaudeAgentOptions(
            system_prompt="{CANARY} prompt",
            cwd="/home/{CANARY}",
            tools=["Read", "Bash({CANARY})", "Edit(/home/{CANARY}/**)"],
            allowed_tools=["WebFetch(domain:{CANARY}.example.com)"],
            mcp_servers={{
                "records": records,
                "files": {{
                    "command": "/opt/{CANARY}/server",
                    "args": ["--token", "{CANARY}"],
                    "env": {{"TOKEN": "{CANARY}"}},
                }},
                "remote": {{
                    "type": "http",
                    "url": "https://{CANARY}.example.com",
                    "headers": {{"Authorization": "Bearer {CANARY}"}},
                }},
            }},
            agents={{
                "reviewer": AgentDefinition(
                    description="{CANARY} d", prompt="{CANARY} p", tools=["Read"]
                )
            }},
            resume="{CANARY}",
        )
        """,
    )
    assert CANARY not in snapshot.model_dump_json()
    assert memory_of(snapshot) is not None
