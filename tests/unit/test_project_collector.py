"""Tests for `collect project`, from the task of step C in docs/specs/mcp-framework-collector.md."""

import json
import textwrap
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from wardscape.collectors.base import CollectionError
from wardscape.collectors.mcp_config import launcher_pins_version
from wardscape.collectors.project import MAX_PYTHON_BYTES, ProjectCollector
from wardscape.collectors.supplement import supplement
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    Agent,
    AgentMemory,
    FileAccess,
    McpServer,
    McpTransport,
    NetworkAccess,
    Tool,
    ToolEffect,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

EXAMPLE = Path(__file__).parents[2] / "examples" / "support-agents"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)
CANARY = "CANARY-7f3a"


def collect(directory: Path) -> Snapshot:
    return ProjectCollector([directory], WHEN).collect()


def write_code(directory: Path, source: str, name: str = "app.py") -> None:
    (directory / name).write_text(textwrap.dedent(source))


def write_config(directory: Path, servers: dict[str, Any], key: str = "mcpServers") -> None:
    (directory / ".mcp.json").write_text(json.dumps({key: servers}))


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in snapshot.edges if edge.kind is kind}


def gaps(snapshot: Snapshot) -> set[str]:
    return {gap.scope for gap in snapshot.gaps}


def test_example_project_states_servers_delegation_tools_and_memory() -> None:
    snapshot = collect(EXAMPLE)
    nodes = {node.id: node for node in snapshot.nodes}
    scope = "support-agents"

    tickets = nodes[f"mcp/{scope}/tickets"]
    assert isinstance(tickets, McpServer)
    assert (tickets.transport, tickets.version_pinned) == (McpTransport.LOCAL_PROCESS, True)
    fetch = nodes[f"mcp/{scope}/web-search"]
    assert isinstance(fetch, McpServer) and fetch.version_pinned is False
    wiki = nodes[f"mcp/{scope}/wiki"]
    assert isinstance(wiki, McpServer)
    assert (wiki.transport, wiki.version_pinned, wiki.origin) == (McpTransport.REMOTE, None, None)

    agent = f"agent/{scope}/"
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == {
        (agent + "Triage", agent + "Billing"),
        (agent + "Researcher", agent + "Writer"),
        # The swarm of desk.py: every member can hand over to every other member.
        *(
            (agent + first, agent + second)
            for first in ("Concierge", "Refunds", "Escalations")
            for second in ("Concierge", "Refunds", "Escalations")
            if first != second
        ),
        # refund_desk.py: a supervisor over two agents, and a swarm handoff.
        (agent + "desk", agent + "orders"),
        (agent + "desk", agent + "payments"),
        (agent + "intake", agent + "escalation"),
        (agent + "ops", agent + "reviewer"),
        # catalog_assistant.py reads Google ADK: sub_agents and AgentTool(agent=...).
        (agent + "Catalog", agent + "Fulfilment"),
        (agent + "Catalog", agent + "Pricing"),
        (agent + "Fulfilment", agent + "Packer"),
        # claims_desk.py reads Pydantic AI: a tool of Claims runs Adjuster.
        (agent + "Claims", agent + "Adjuster"),
        # returns_desk.py reads Agent Framework: a sequential workflow.
        (agent + "Inspector", agent + "Refunder"),
        # ledger_desk.py reads smolagents: Bookkeeper manages Auditor.
        (agent + "Bookkeeper", agent + "Auditor"),
        # policy_desk.py reads LlamaIndex: Appraiser may hand off to Underwriter only.
        (agent + "Appraiser", agent + "Underwriter"),
        # intake_desk.py reads Semantic Kernel: Receptionist hands off to Reviewer.
        (agent + "Receptionist", agent + "Reviewer"),
    }
    tool = f"tool/{scope}/"
    # ops_assistant.py has its own test in test_claude_sdk.py and in the checks below.
    claude_agents = {agent + name for name in ("ops", "reviewer", "helper", "resumed")}
    assert {(s, t) for s, t in edges(snapshot, EdgeKind.CAN_INVOKE) if s not in claude_agents} == {
        (agent + "Billing", tool + "lookup_customer"),
        (agent + "Billing", tool + "issue_refund"),
        (agent + "Triage", tool + "lookup_customer"),
        (agent + "Triage", tool + "WebSearchTool"),
        (agent + "Concierge", tool + "check_order"),
        (agent + "Concierge", tool + "calculator"),
        (agent + "orders", tool + "look_up_order"),
        (agent + "orders", tool + "web_search_preview"),
        (agent + "payments", tool + "refund_order"),
        (agent + "escalation", tool + "refund_order"),
        (agent + "auditor", tool + "look_up_order"),
        (agent + "Catalog", tool + "reserve_item"),
        (agent + "Catalog", tool + "load_memory"),
        (agent + "Pricing", tool + "check_stock"),
        (agent + "Pricing", tool + "google_search"),
        (agent + "Packer", tool + "LabelPrinter"),
        (agent + "Claims", tool + "web_search"),
        (agent + "Claims", tool + "ask_adjuster"),
        (agent + "Adjuster", tool + "web_search"),
        (agent + "Adjuster", tool + "close_claim"),
        (agent + "Inspector", tool + "web_search"),
        (agent + "Refunder", tool + "approve_return"),
        (agent + "Bookkeeper", tool + "post_entry"),
        (agent + "Bookkeeper", tool + "python_executor"),
        (agent + "Underwriter", tool + "policy_search"),
        (agent + "Receptionist", tool + "FormsPlugin"),
    }
    # policy_desk.py: Underwriter retrieves from the index that its query engine tool wraps.
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == {
        (agent + "Underwriter", f"index/{scope}/policy_index")
    }
    # Bookkeeper authorizes every import locally, so its code reaches any file and host.
    executor = nodes[tool + "python_executor"]
    assert isinstance(executor, Tool)
    assert (executor.effect, executor.file_access, executor.network_access) == (
        ToolEffect.CODE_EXECUTION,
        FileAccess.FULL,
        NetworkAccess.OPEN,
    )
    assert nodes[tool + "WebSearchTool"].model_dump()["origin"] == ToolOrigin.PLATFORM
    memory = nodes[f"memory/{scope}/crew"]
    assert isinstance(memory, AgentMemory) and memory.scope == "shared"
    members = {agent + "Researcher", agent + "Writer"}
    desk = {agent + "Concierge", agent + "Refunds"}
    session = nodes[f"memory/{scope}/session"]
    assert isinstance(session, AgentMemory) and session.scope == "shared"
    both = {agent + "Triage", agent + "Billing"}
    assert {s for s, t in edges(snapshot, EdgeKind.READS_MEMORY) if t == session.id} == both
    # refund_desk.py: the checkpointer serves the supervisor and its agents, the store the swarm.
    supervised = {agent + name for name in ("desk", "orders", "payments")}
    swarm = {agent + name for name in ("intake", "escalation")}
    checkpointer = nodes[f"memory/{scope}/checkpointer"]
    assert isinstance(checkpointer, AgentMemory) and checkpointer.scope is None
    assert {
        s for s, t in edges(snapshot, EdgeKind.READS_MEMORY) if t == checkpointer.id
    } == supervised
    store = nodes[f"memory/{scope}/store"]
    assert {s for s, t in edges(snapshot, EdgeKind.READS_MEMORY) if t == store.id} == swarm
    stored = {agent + "ops", agent + "resumed"}
    # ops_assistant.py resumes a stored conversation by a literal id in one agent and by a caller's
    # choice in another.
    ops_memory = nodes[f"memory/{scope}/ops-conversation"]
    assert isinstance(ops_memory, AgentMemory) and ops_memory.scope == "shared"
    caller_memory = nodes[f"memory/{scope}/resumed-conversation"]
    assert isinstance(caller_memory, AgentMemory) and caller_memory.scope is None
    readers = members | both | desk | supervised | swarm | stored
    adk_agents = {agent + name for name in ("Catalog", "Fulfilment", "Packer")}
    # catalog_assistant.py: the memory bank is keyed by user, and the session service has no scope.
    bank = nodes[f"memory/{scope}/memory_service"]
    assert isinstance(bank, AgentMemory) and bank.scope == "user"
    adk = f"memory/{scope}/session_service"
    sessions = nodes[adk]
    assert isinstance(sessions, AgentMemory) and sessions.scope is None
    reads = edges(snapshot, EdgeKind.READS_MEMORY)
    assert {s for s, t in reads if t == bank.id} == {agent + "Catalog"}
    # Pricing is an agent tool of Catalog, so it shares the bank but not the session service.
    writes = edges(snapshot, EdgeKind.WRITES_MEMORY)
    assert {s for s, t in writes if t == bank.id} == {
        agent + name for name in ("Catalog", "Fulfilment", "Packer", "Pricing")
    }
    assert {s for s, t in writes if t == adk} == {
        agent + name for name in ("Catalog", "Fulfilment", "Packer")
    }
    assert {s for s, _ in reads} == readers | adk_agents
    assert {s for s, _ in writes} == readers | adk_agents | {agent + "Pricing"}


def test_example_project_reports_what_it_cannot_state() -> None:
    reported = gaps(collect(EXAMPLE))
    scope = "support-agents"
    assert f"mcp/{scope}/tickets.provides" in reported
    # Triage uses an MCP server, whose tools are not read.
    assert f"agent/{scope}/Triage.tools" in reported
    assert f"agent/{scope}/Billing.tools" not in reported
    # The session of triage.py is read and written by Triage and by Billing, which it hands off to.
    assert f"agent/{scope}/Billing.reads_memory" not in reported
    assert f"agent/{scope}/Triage.writes_memory" not in reported
    assert f"agent/{scope}/Writer.reads_memory" not in reported
    # refund_desk.py: tools from a server at run time, a hand-built graph, a checkpointer and a
    # store whose scope the code does not state, and servers whose tools are not read.
    assert f"agent/{scope}/tracker.tools" in reported
    assert f"agent/{scope}/auditor.delegates_to" in reported
    assert f"app/{scope}.frameworks" in reported
    assert f"memory/{scope}/checkpointer.scope" in reported
    assert f"mcp/{scope}/ledger.provides" in reported
    assert f"agent/{scope}/orders.tools" not in reported
    assert f"agent/{scope}/Billing.inputs" in reported
    assert f"tool/{scope}/issue_refund.writes" in reported


def test_snapshot_keeps_no_value_of_a_file(tmp_path: Path) -> None:
    write_config(
        tmp_path,
        {
            "tickets": {
                "command": "npx",
                "args": ["-y", f"@acme/{CANARY}@1.2.3", f"--token={CANARY}"],
                "env": {"TOKEN": CANARY},
            },
            "wiki": {"url": f"https://{CANARY}.example.com/mcp", "headers": {"X": CANARY}},
        },
    )
    write_code(
        tmp_path,
        f"""
        from agents import Agent, function_tool

        @function_tool
        def read_note(note_id: str) -> str:
            "{CANARY} description"
            return "{CANARY}"

        helper = Agent(name="helper", instructions="{CANARY} prompt", tools=[read_note])
        """,
    )
    assert CANARY not in collect(tmp_path).model_dump_json()


def test_the_source_is_parsed_and_never_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    write_code(
        tmp_path,
        f"""
        from pathlib import Path
        from agents import Agent

        Path({str(marker)!r}).write_text("ran")
        helper = Agent(name="helper")
        """,
    )
    collect(tmp_path)
    assert not marker.exists()


def test_unresolved_handoffs_and_tools_are_gaps_not_empty_lists(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from agents import Agent
        from my_tools import load

        specialists = load()
        planner = Agent(name="planner", tools=load(), handoffs=specialists)
        """,
    )
    snapshot = collect(tmp_path)
    scope = tmp_path.name
    assert {f"agent/{scope}/planner.tools", f"agent/{scope}/planner.delegates_to"} <= gaps(snapshot)
    assert not edges(snapshot, EdgeKind.DELEGATES_TO)


def test_relationships_added_after_creation_are_gaps(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from agents import Agent

        worker = Agent(name="worker")
        boss = Agent(name="boss")
        boss.handoffs.append(worker)
        worker.tools = []
        """,
    )
    reported = gaps(collect(tmp_path))
    assert f"agent/{tmp_path.name}/boss.delegates_to" in reported
    assert f"agent/{tmp_path.name}/worker.tools" in reported


def test_agent_as_tool_is_a_delegation_and_a_cycle_is_kept(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from agents import Agent

        a = Agent(name="a")
        b = Agent(name="b", handoffs=[a])
        a.handoffs = [b]
        c = Agent(name="c", tools=[a.as_tool(tool_name="ask_a")])
        """,
    )
    snapshot = collect(tmp_path)
    prefix = f"agent/{tmp_path.name}/"
    assert (prefix + "c", prefix + "a") in edges(snapshot, EdgeKind.DELEGATES_TO)
    assert (prefix + "b", prefix + "a") in edges(snapshot, EdgeKind.DELEGATES_TO)


def test_crew_delegation_needs_a_sequential_crew_with_listed_agents(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from crewai import Agent, Crew, Process

        lead = Agent(role="Lead", allow_delegation=True)
        peer = Agent(role="Peer", allow_delegation=False)
        loner = Agent(role="Loner", allow_delegation=True)
        managed = Crew(agents=[lead, peer], process=Process.hierarchical)
        """,
    )
    snapshot = collect(tmp_path)
    scope = tmp_path.name
    assert not edges(snapshot, EdgeKind.DELEGATES_TO)
    assert {f"agent/{scope}/Lead.delegates_to", f"agent/{scope}/Loner.delegates_to"} <= gaps(
        snapshot
    )
    assert not edges(snapshot, EdgeKind.READS_MEMORY)


def test_crew_without_memory_states_that_there_is_none(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from crewai import Agent, Crew

        solo = Agent(role="Solo")
        crew = Crew(agents=[solo], memory=False)
        """,
    )
    reported = gaps(collect(tmp_path))
    assert f"agent/{tmp_path.name}/Solo.reads_memory" not in reported
    assert f"agent/{tmp_path.name}/Solo.delegates_to" not in reported


def test_servers_of_two_files_that_disagree_become_unknown(tmp_path: Path) -> None:
    write_config(tmp_path, {"tickets": {"command": "npx", "args": ["pkg@1.2.3"]}})
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"tickets": {"url": "https://example.com/mcp"}}})
    )
    snapshot = collect(tmp_path)
    server = next(node for node in snapshot.nodes if isinstance(node, McpServer))
    assert (server.transport, server.version_pinned) == (None, None)
    assert f"{server.id}.transport" in gaps(snapshot)


def test_vs_code_servers_key_is_read(tmp_path: Path) -> None:
    write_config(tmp_path, {"docs": {"type": "sse", "url": "https://example.com/sse"}}, "servers")
    server = next(node for node in collect(tmp_path).nodes if isinstance(node, McpServer))
    assert server.transport is McpTransport.REMOTE


@pytest.mark.parametrize(
    ("command", "args", "pinned"),
    [
        ("npx", ["-y", "@acme/tickets@2.4.1"], True),
        ("npx", ["-y", "@acme/tickets"], False),
        ("npx", ["@acme/tickets@latest"], False),
        ("npx", ["pkg@^1.2.0"], False),
        ("npx", ["./local-server"], None),
        ("uvx", ["mcp-server-fetch==2025.1.0"], True),
        ("uvx", ["mcp-server-fetch"], False),
        ("uvx", ["--from", "pkg==1.0.2", "tool"], True),
        ("pipx", ["run", "pkg"], False),
        ("docker", ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/acme/s@sha256:" + "a" * 64], True),
        ("docker", ["run", "-i", "ghcr.io/acme/s"], False),
        ("docker", ["run", "ghcr.io/acme/s:latest"], False),
        ("docker", ["run", "ghcr.io/acme/s:1.2.3"], None),
        ("node", ["server.js"], None),
        ("npx", "not a list", None),
    ],
)
def test_launcher_pins_version(command: str, args: Any, pinned: bool | None) -> None:
    assert launcher_pins_version(command, args) is pinned


@pytest.mark.parametrize(
    "content",
    ['{"mcpServers": ', '{"mcpServers": {"a": 1}}', '{"other": {}}', '{"mcpServers": []}'],
)
def test_a_file_that_is_not_understood_is_a_gap_without_its_content(
    tmp_path: Path, content: str
) -> None:
    (tmp_path / ".mcp.json").write_text(content)
    snapshot = collect(tmp_path)
    assert f"app/{tmp_path.name}.files" in gaps(snapshot)


def test_a_python_syntax_error_and_a_large_file_are_gaps(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("from agents import (")
    (tmp_path / "big.py").write_text("#" * (MAX_PYTHON_BYTES + 1))
    snapshot = collect(tmp_path)
    reasons = " ".join(gap.reason for gap in snapshot.gaps if gap.scope.endswith(".files"))
    assert "broken.py: the file is not valid Python source" in reasons
    assert "big.py: too large to read" in reasons


def test_deeply_nested_source_does_not_stop_the_run(tmp_path: Path) -> None:
    (tmp_path / "deep.py").write_text("from agents import Agent\nx = " + "[" * 5000 + "]" * 5000)
    write_config(tmp_path, {"a": {"command": "node"}})
    snapshot = collect(tmp_path)
    assert any(isinstance(node, McpServer) for node in snapshot.nodes)


def test_symbolic_links_and_skipped_directories_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    write_code(outside, 'from agents import Agent\nleak = Agent(name="leak")\n')
    project = tmp_path / "project"
    project.mkdir()
    (project / "link").symlink_to(outside)
    (project / "linked.py").symlink_to(outside / "app.py")
    (project / "node_modules").mkdir()
    write_code(project / "node_modules", 'from agents import Agent\nx = Agent(name="vendored")\n')
    assert not [node for node in collect(project).nodes if isinstance(node, Agent)]


def test_ids_stay_unique_for_equal_names(tmp_path: Path) -> None:
    write_code(
        tmp_path,
        """
        from agents import Agent

        first = Agent(name="same name")
        second = Agent(name="same/name")
        """,
    )
    ids = [node.id for node in collect(tmp_path).nodes if isinstance(node, Agent)]
    assert sorted(ids) == [f"agent/{tmp_path.name}/same-name", f"agent/{tmp_path.name}/same-name-2"]


def test_a_missing_path_and_an_unknown_file_type_are_errors(tmp_path: Path) -> None:
    with pytest.raises(CollectionError):
        ProjectCollector([tmp_path / "missing"], WHEN).collect()
    (tmp_path / "notes.txt").write_text("x")
    with pytest.raises(CollectionError):
        ProjectCollector([tmp_path / "notes.txt"], WHEN).collect()


def test_a_manifest_closes_the_gaps_of_delegation_and_server_tools(tmp_path: Path) -> None:
    write_config(tmp_path, {"tickets": {"command": "node", "args": ["server.js"]}})
    write_code(
        tmp_path,
        """
        from agents import Agent
        from elsewhere import team

        lead = Agent(name="lead", handoffs=team)
        """,
    )
    collected = collect(tmp_path)
    scope = tmp_path.name
    assert {f"agent/{scope}/lead.delegates_to", f"mcp/{scope}/tickets.provides"} <= gaps(collected)

    def node(node_id: str, kind: str) -> dict[str, str]:
        return {"id": node_id, "kind": kind, "name": node_id, "provenance": "declared"}

    def edge(source: str, target: str, kind: str) -> dict[str, str]:
        return {"source": source, "target": target, "kind": kind, "provenance": "declared"}

    lead, peer = f"agent/{scope}/lead", f"agent/{scope}/peer"
    stated = Snapshot.model_validate(
        {
            "schema_version": "0.8",
            "collected_at": WHEN,
            "source": "manifest",
            "nodes": [
                node(lead, "agent"),
                node(peer, "agent"),
                node(f"mcp/{scope}/tickets", "mcp_server"),
                node(f"tool/{scope}/create", "tool"),
            ],
            "edges": [
                edge(lead, peer, "delegates_to"),
                edge(f"mcp/{scope}/tickets", f"tool/{scope}/create", "provides"),
            ],
            "gaps": [],
        }
    )
    combined = supplement(collected, stated)
    assert f"agent/{scope}/lead.delegates_to" not in gaps(combined)
    assert f"mcp/{scope}/tickets.provides" not in gaps(combined)
    assert (lead, peer) in edges(combined, EdgeKind.DELEGATES_TO)
