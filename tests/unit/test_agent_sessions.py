"""Tests for the framework gap, cross-file imports and Agents SDK sessions of `collect project`.

Intent: the task that extends docs/specs/agent-framework-readers.md (more frameworks, sessions).
"""

import textwrap
from pathlib import Path

import pytest

from wardscape.collectors.project import ProjectCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import AgentMemory, MemoryScope
from wardscape.model.snapshot import Snapshot

CANARY = "CANARY-9b21"


def collect(directory: Path) -> Snapshot:
    return ProjectCollector([directory]).collect()


def write(directory: Path, source: str, name: str = "app.py") -> None:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))


def memories(snapshot: Snapshot) -> dict[str, AgentMemory]:
    return {n.id: n for n in snapshot.nodes if isinstance(n, AgentMemory)}


def edge_pairs(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in snapshot.edges if e.kind is kind}


def gap_reasons(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def only_memory(directory: Path, source: str) -> tuple[Snapshot, AgentMemory]:
    write(directory, source)
    snapshot = collect(directory)
    (memory,) = memories(snapshot).values()
    return snapshot, memory


@pytest.mark.parametrize(
    ("statement", "framework"),
    [
        ("from langgraph.graph import StateGraph", "langgraph"),
        ("import langchain.agents", "langchain"),
        ("from google.adk.agents import Agent", "google.adk"),
        ("from google import adk", "google.adk"),
        ("from strands import Agent", "strands"),
        ("from pydantic_ai import Agent", "pydantic_ai"),
        ("from claude_agent_sdk import query", "claude_agent_sdk"),
        ("from llama_index.core.agent import ReActAgent", "llama_index"),
        ("from agent_framework import ChatAgent", "agent_framework"),
        ("from smolagents import CodeAgent", "smolagents"),
        ("from autogen_agentchat.agents import AssistantAgent", "autogen_agentchat"),
        ("import semantic_kernel", "semantic_kernel"),
    ],
)
def test_a_file_of_an_unread_framework_is_a_gap_naming_framework_and_file(
    tmp_path: Path, statement: str, framework: str
) -> None:
    write(tmp_path, statement + "\n", "graphs/refunds.py")
    reasons = gap_reasons(collect(tmp_path))
    reason = reasons[f"app/{tmp_path.name}.frameworks"]
    assert framework in reason and "graphs/refunds.py" in reason


def test_a_framework_that_is_read_and_a_file_without_one_give_no_framework_gap(
    tmp_path: Path,
) -> None:
    write(tmp_path, "from agents import Agent\nhelper = Agent(name='h')\n")
    write(tmp_path, "import json\nfrom langgraphs import x\n", "other.py")
    assert not [s for s in gap_reasons(collect(tmp_path)) if s.endswith(".frameworks")]


def test_each_file_of_one_unread_framework_is_named(tmp_path: Path) -> None:
    write(tmp_path, "import langgraph\n", "a.py")
    write(tmp_path, "from strands import Agent\n", "b.py")
    reason = gap_reasons(collect(tmp_path))[f"app/{tmp_path.name}.frameworks"]
    assert "a.py: imports langgraph" in reason and "b.py: imports strands" in reason


STARTING = """
    from agents import Agent, Runner, SQLiteSession

    billing = Agent(name="Billing")
    triage = Agent(name="Triage", handoffs=[billing])
    session = SQLiteSession("{id}", "{path}")
    result = Runner.run_sync(triage, "hi", session=session)
"""


def test_a_session_run_links_the_starting_agent_and_the_agents_it_hands_off_to(
    tmp_path: Path,
) -> None:
    snapshot, memory = only_memory(tmp_path, STARTING.format(id="main", path="chat.db"))
    scope = tmp_path.name
    both = {f"agent/{scope}/Triage", f"agent/{scope}/Billing"}
    assert edge_pairs(snapshot, EdgeKind.READS_MEMORY) == {(a, memory.id) for a in both}
    assert edge_pairs(snapshot, EdgeKind.WRITES_MEMORY) == {(a, memory.id) for a in both}
    assert memory.scope is MemoryScope.SHARED
    reported = gap_reasons(snapshot)
    for agent in both:
        assert f"{agent}.reads_memory" not in reported
        assert f"{agent}.writes_memory" not in reported


def test_an_agent_used_as_a_tool_does_not_share_the_session_of_the_run(tmp_path: Path) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        helper = Agent(name="Helper")
        triage = Agent(name="Triage", tools=[helper.as_tool(tool_name="help")])
        Runner.run_sync(triage, "hi", session=SQLiteSession("a", "a.db"))
        """,
    )
    linked = {s for s, _ in edge_pairs(snapshot, EdgeKind.READS_MEMORY)}
    assert linked == {f"agent/{tmp_path.name}/Triage"}
    assert f"agent/{tmp_path.name}/Helper.reads_memory" in gap_reasons(snapshot)


def test_as_tool_with_a_session_links_the_agent_that_it_wraps(tmp_path: Path) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        """
        from agents import Agent, SQLiteSession

        helper = Agent(name="Helper")
        triage = Agent(name="Triage", tools=[helper.as_tool(session=SQLiteSession("a", "a.db"))])
        """,
    )
    linked = {s for s, _ in edge_pairs(snapshot, EdgeKind.READS_MEMORY)}
    assert linked == {f"agent/{tmp_path.name}/Helper"}


@pytest.mark.parametrize("method", ["run", "run_sync", "run_streamed"])
def test_every_runner_method_links(tmp_path: Path, method: str) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        f"""
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")
        Runner.{method}(triage, "hi", session=SQLiteSession("a", "a.db"))
        """,
    )
    assert len(edge_pairs(snapshot, EdgeKind.WRITES_MEMORY)) == 1


@pytest.mark.parametrize(
    "extra",
    [
        "conversation_id='conv-1'",
        "previous_response_id=prior",
        "session=session_from_caller",
        "**options",
    ],
)
def test_a_run_that_is_not_understood_keeps_the_memory_gaps_of_its_agent(
    tmp_path: Path, extra: str
) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        f"""
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")
        Runner.run_sync(triage, "hi", session=SQLiteSession("a", "a.db"))
        Runner.run_sync(triage, "again", {extra})
        """,
    )
    reported = gap_reasons(snapshot)
    assert f"agent/{tmp_path.name}/Triage.reads_memory" in reported
    assert f"agent/{tmp_path.name}/Triage.writes_memory" in reported


def test_a_run_without_a_session_does_not_keep_the_gaps_of_a_linked_agent(
    tmp_path: Path,
) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")
        Runner.run_sync(triage, "hi", session=SQLiteSession("a", "a.db"))
        Runner.run_sync(triage, "stateless")
        """,
    )
    assert f"agent/{tmp_path.name}/Triage.reads_memory" not in gap_reasons(snapshot)


def test_an_agent_that_no_session_reaches_keeps_its_memory_gaps(tmp_path: Path) -> None:
    write(
        tmp_path, "from agents import Agent, Runner\nt = Agent(name='T')\nRunner.run_sync(t, 'x')\n"
    )
    assert f"agent/{tmp_path.name}/T.reads_memory" in gap_reasons(collect(tmp_path))


def test_a_session_nobody_runs_is_still_a_memory_node_with_no_readers(tmp_path: Path) -> None:
    snapshot, memory = only_memory(
        tmp_path, "from agents import SQLiteSession\ns = SQLiteSession('a', 'a.db')\n"
    )
    assert memory.name == "s"
    assert not edge_pairs(snapshot, EdgeKind.READS_MEMORY)


@pytest.mark.parametrize(
    ("construction", "nodes"),
    [
        ("SQLiteSession('a')", 1),
        ("AsyncSQLiteSession('a')", 1),
        ("AdvancedSQLiteSession('a', 'a.db')", 1),
        ("SQLAlchemySession('a', engine=engine)", 1),
        ("SQLAlchemySession.from_url('a', url='postgresql+asyncpg://db/app')", 1),
        ("RedisSession('a', redis_client=client)", 1),
        ("RedisSession.from_url('a', url='redis://cache')", 1),
        ("MongoDBSession('a', client=client)", 1),
        ("DaprSession('a', state_store_name='s', dapr_client=client)", 1),
        ("OpenAIConversationsSession(conversation_id='conv')", 1),
        # A wrapper and the session it wraps are two constructions.
        ("OpenAIResponsesCompactionSession(underlying_session=SQLiteSession('a'))", 2),
        ("EncryptedSession('a', SQLiteSession('a'), 'key')", 2),
    ],
)
def test_each_session_construction_is_one_memory_node(
    tmp_path: Path, construction: str, nodes: int
) -> None:
    write(
        tmp_path,
        f"""
        from agents import (
            AsyncSQLiteSession, OpenAIConversationsSession, OpenAIResponsesCompactionSession,
            SQLiteSession,
        )
        from agents.extensions.memory import (
            AdvancedSQLiteSession, DaprSession, EncryptedSession, MongoDBSession, RedisSession,
            SQLAlchemySession,
        )

        engine = client = None
        store = {construction}
        """,
    )
    found = memories(collect(tmp_path))
    assert len(found) == nodes
    assert "store" in {m.name for m in found.values()}


@pytest.mark.parametrize(
    ("body", "scope"),
    [
        ("SQLiteSession('a')", MemoryScope.SHARED),
        ("SQLiteSession('a', ':memory:')", MemoryScope.SHARED),
        ("SQLiteSession(user_id)", MemoryScope.SHARED),
        ("SQLiteSession('a', 'chat.db')", MemoryScope.SHARED),
        ("SQLiteSession(user_id, 'chat.db')", None),
        ("SQLiteSession('a', db_path)", MemoryScope.SHARED),
        ("SQLAlchemySession.from_url('a', url='sqlite+aiosqlite:///:memory:')", MemoryScope.SHARED),
        ("SQLAlchemySession.from_url('a', url='postgresql://db/x')", MemoryScope.SHARED),
        ("SQLAlchemySession.from_url(user_id, url='postgresql://db/x')", None),
        ("SQLAlchemySession('a', engine=engine)", MemoryScope.SHARED),
        ("RedisSession.from_url('a', url='redis://cache')", MemoryScope.SHARED),
        ("RedisSession.from_url(user_id, url='redis://cache')", None),
        ("MongoDBSession('a', client=client)", MemoryScope.SHARED),
        ("DaprSession(user_id, state_store_name='s', dapr_client=client)", None),
        ("OpenAIConversationsSession(conversation_id='conv')", MemoryScope.SHARED),
        ("OpenAIConversationsSession()", None),
        ("EncryptedSession('a', SQLiteSession('x', 'c.db'), 'key')", MemoryScope.SHARED),
        ("EncryptedSession(user_id, SQLiteSession(user_id, 'c.db'), 'key')", None),
        (
            "OpenAIResponsesCompactionSession(underlying_session=SQLiteSession('x'))",
            MemoryScope.SHARED,
        ),
    ],
)
def test_scope_of_a_session_made_at_module_level(
    tmp_path: Path, body: str, scope: MemoryScope | None
) -> None:
    snapshot, memory = only_memory_named(tmp_path, body)
    assert memory.scope is scope
    assert (f"{memory.id}.scope" in gap_reasons(snapshot)) is (scope is None)


def only_memory_named(directory: Path, body: str) -> tuple[Snapshot, AgentMemory]:
    write(
        directory,
        f"""
        from agents import (
            AsyncSQLiteSession, OpenAIConversationsSession, OpenAIResponsesCompactionSession,
            SQLiteSession,
        )
        from agents.extensions.memory import (
            DaprSession, EncryptedSession, MongoDBSession, RedisSession, SQLAlchemySession,
        )

        engine = client = user_id = db_path = None
        store = {body}
        """,
    )
    snapshot = collect(directory)
    nodes = memories(snapshot)
    (memory,) = [m for m in nodes.values() if m.name == "store"]
    return snapshot, memory


def test_an_in_memory_session_made_inside_a_function_is_scoped_to_the_session(
    tmp_path: Path,
) -> None:
    _, memory = only_memory(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        def answer(question):
            session = SQLiteSession("a")
            return Runner.run_sync(Agent(name="T"), question, session=session)
        """,
    )
    assert memory.scope is MemoryScope.SESSION


def test_a_stored_session_with_a_literal_id_made_inside_a_function_is_shared(
    tmp_path: Path,
) -> None:
    _, memory = only_memory(
        tmp_path,
        """
        from agents import SQLiteSession

        def make():
            return SQLiteSession("a", "chat.db")
        """,
    )
    assert memory.scope is MemoryScope.SHARED


@pytest.mark.parametrize(
    ("body", "limited"),
    [
        ("RedisSession.from_url('a', url='redis://c', ttl=3600)", True),
        ("DaprSession('a', state_store_name='s', dapr_client=c, ttl=60)", True),
        ("EncryptedSession('a', SQLiteSession('a', 'c.db'), 'key')", True),
        ("RedisSession.from_url('a', url='redis://c')", None),
        ("RedisSession.from_url('a', url='redis://c', ttl=seconds)", None),
        ("SQLiteSession('a', 'c.db')", None),
    ],
)
def test_retention_is_limited_for_a_literal_ttl_and_for_an_encrypted_session(
    tmp_path: Path, body: str, limited: bool | None
) -> None:
    write(
        tmp_path,
        f"""
        from agents import SQLiteSession
        from agents.extensions.memory import DaprSession, EncryptedSession, RedisSession

        c = seconds = None
        store = {body}
        """,
    )
    (memory,) = [m for m in memories(collect(tmp_path)).values() if m.name == "store"]
    assert memory.retention_limited is limited


def test_the_snapshot_keeps_no_session_id_path_url_or_key(tmp_path: Path) -> None:
    write(
        tmp_path,
        f"""
        from agents import Agent, Runner, SQLiteSession
        from agents.extensions.memory import EncryptedSession, RedisSession, SQLAlchemySession

        inner = SQLiteSession("{CANARY}-id", "/var/{CANARY}/chat.db")
        cache = RedisSession.from_url("{CANARY}-r", url="redis://user:{CANARY}@{CANARY}.example")
        sql = SQLAlchemySession.from_url("{CANARY}-s", url="postgresql://{CANARY}:pw@db/x")
        secret = EncryptedSession("{CANARY}-e", inner, "{CANARY}-key")
        agent = Agent(name="a", instructions="{CANARY} prompt")
        Runner.run_sync(agent, "{CANARY} input", session=secret, conversation_id="{CANARY}-c")
        Runner.run_sync(agent, "hi", session=SQLiteSession("{CANARY}-inline", "{CANARY}.db"))
        """,
    )
    assert CANARY not in collect(tmp_path).model_dump_json()


def test_a_name_imported_from_another_file_of_the_run_is_resolved(tmp_path: Path) -> None:
    write(
        tmp_path,
        """
        from agents import Agent, SQLiteSession, function_tool

        @function_tool
        def refund(order: str) -> str:
            return order

        billing = Agent(name="Billing", tools=[refund])
        store = SQLiteSession("a", "a.db")
        """,
        "pkg/shared.py",
    )
    write(tmp_path, "", "pkg/__init__.py")
    write(
        tmp_path,
        """
        from agents import Agent, Runner
        from pkg.shared import billing, store

        triage = Agent(name="Triage", handoffs=[billing])
        Runner.run_sync(triage, "hi", session=store)
        """,
    )
    snapshot = collect(tmp_path)
    scope = tmp_path.name
    assert (f"agent/{scope}/Triage", f"agent/{scope}/Billing") in edge_pairs(
        snapshot, EdgeKind.DELEGATES_TO
    )
    assert len(memories(snapshot)) == 1
    assert {s for s, _ in edge_pairs(snapshot, EdgeKind.WRITES_MEMORY)} == {
        f"agent/{scope}/Triage",
        f"agent/{scope}/Billing",
    }
    assert f"agent/{scope}/Billing.tools" not in gap_reasons(snapshot)
    assert len([n for n in snapshot.nodes if n.id.startswith("tool/")]) == 1


def test_a_relative_import_is_resolved_inside_the_directory(tmp_path: Path) -> None:
    write(tmp_path, "from agents import Agent\nbilling = Agent(name='Billing')\n", "pkg/team.py")
    write(
        tmp_path,
        """
        from agents import Agent
        from .team import billing

        t = Agent(name='T', handoffs=[billing])
        """,
        "pkg/main.py",
    )
    snapshot = collect(tmp_path)
    assert edge_pairs(snapshot, EdgeKind.DELEGATES_TO)


def test_an_import_does_not_reach_outside_the_directory_or_through_a_link(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    project = tmp_path / "project"
    write(outside, "from agents import Agent\nbilling = Agent(name='Billing')\n", "team.py")
    write(outside, "from agents import Agent\nlinked = Agent(name='Linked')\n", "linked_real.py")
    project.mkdir()
    (project / "team_link.py").symlink_to(outside / "linked_real.py")
    (project / "linkdir").symlink_to(outside, target_is_directory=True)
    write(
        project,
        """
        from agents import Agent
        from team import billing
        from team_link import linked
        from linkdir.team import billing as through_directory
        from ..outside.team import billing as above

        t = Agent(name="T", handoffs=[billing, linked, through_directory, above])
        """,
    )
    snapshot = collect(project)
    assert not edge_pairs(snapshot, EdgeKind.DELEGATES_TO)
    assert f"agent/{project.name}/T.delegates_to" in gap_reasons(snapshot)
    assert not [n for n in snapshot.nodes if n.id.endswith("Billing")]


def test_files_that_import_each_other_do_not_stop_the_run(tmp_path: Path) -> None:
    write(
        tmp_path,
        "from agents import Agent\nfrom b import y\nx = Agent(name='X', handoffs=[y])\n",
        "a.py",
    )
    write(
        tmp_path,
        "from agents import Agent\nfrom a import x\ny = Agent(name='Y', handoffs=[x])\n",
        "b.py",
    )
    snapshot = collect(tmp_path)
    assert {n.name for n in snapshot.nodes if n.id.startswith("agent/")} == {"X", "Y"}


def test_a_session_of_an_unknown_backend_made_inside_a_function_has_no_scope(
    tmp_path: Path,
) -> None:
    snapshot, memory = only_memory(
        tmp_path,
        """
        from agents.extensions.memory import SQLAlchemySession

        def make(engine):
            return SQLAlchemySession("a", engine=engine)
        """,
    )
    assert memory.scope is None
    assert f"{memory.id}.scope" in gap_reasons(snapshot)


def test_a_relative_import_does_not_climb_above_the_directory(tmp_path: Path) -> None:
    write(tmp_path, "from agents import Agent\nbilling = Agent(name='Billing')\n", "pkg/team.py")
    write(
        tmp_path,
        """
        from agents import Agent
        from ....team import billing

        t = Agent(name='T', handoffs=[billing])
        """,
        "pkg/sub/main.py",
    )
    snapshot = collect(tmp_path)
    assert not edge_pairs(snapshot, EdgeKind.DELEGATES_TO)


def test_files_with_one_relative_name_in_two_given_directories_are_both_read(
    tmp_path: Path,
) -> None:
    for service, agent in (("svc_a", "A"), ("svc_b", "B")):
        write(
            tmp_path / service, f"from agents import Agent\nx = Agent(name='{agent}')\n", "main.py"
        )
    snapshot = ProjectCollector([tmp_path / "svc_a", tmp_path / "svc_b"]).collect()
    assert {n.name for n in snapshot.nodes if n.id.startswith("agent/")} == {"A", "B"}


def test_two_functions_that_each_make_a_session_do_not_share_one_name(tmp_path: Path) -> None:
    snapshot, _ = only_memory_pair(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")

        def per_call(question):
            session = SQLiteSession("a")
            return Runner.run_sync(triage, question, session=session)

        def stored(question):
            session = SQLiteSession("all", "chats.db")
            return Runner.run_sync(triage, question, session=session)
        """,
    )
    reported = gap_reasons(snapshot)
    assert f"agent/{tmp_path.name}/Triage.reads_memory" in reported


def test_a_session_that_is_a_parameter_is_not_the_module_level_session(tmp_path: Path) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")
        session = SQLiteSession("all", "chats.db")

        def answer(question, session):
            return Runner.run_sync(triage, question, session=session)
        """,
    )
    assert not edge_pairs(snapshot, EdgeKind.READS_MEMORY)
    assert f"agent/{tmp_path.name}/Triage.reads_memory" in gap_reasons(snapshot)


def test_a_long_chain_of_importing_files_does_not_stop_the_run(tmp_path: Path) -> None:
    count = 300
    for number in range(count):
        following = (
            f"from m{number + 1} import a{number + 1} as nxt\n" if number < count - 1 else ""
        )
        write(
            tmp_path,
            f"from agents import Agent\n{following}a{number} = Agent(name='A{number}')\n",
            f"m{number}.py",
        )
    snapshot = collect(tmp_path)
    assert len([n for n in snapshot.nodes if n.id.startswith("agent/")]) == count
    assert not [g for g in snapshot.gaps if g.scope.endswith(".files")]


def only_memory_pair(directory: Path, source: str) -> tuple[Snapshot, list[AgentMemory]]:
    write(directory, source)
    snapshot = collect(directory)
    found = list(memories(snapshot).values())
    assert len(found) == 2
    return snapshot, found


SHARED_MODULE = """
    from agents import Agent, SQLiteSession

    store = SQLiteSession("all", "chats.db")
    billing = Agent(name="Billing")
"""


def test_an_imported_session_is_not_followed_where_the_file_also_assigns_the_name(
    tmp_path: Path,
) -> None:
    write(tmp_path, SHARED_MODULE, "shared.py")
    write(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession
        from shared import store

        triage = Agent(name="Triage")

        def per_call(question):
            store = SQLiteSession("tmp")
            return Runner.run_sync(triage, question, session=store)

        Runner.run_sync(triage, "hi", session=store)
        """,
    )
    snapshot = collect(tmp_path)
    assert f"agent/{tmp_path.name}/Triage.reads_memory" in gap_reasons(snapshot)


def test_an_imported_agent_is_not_used_where_a_parameter_has_its_name(tmp_path: Path) -> None:
    write(tmp_path, SHARED_MODULE, "shared.py")
    write(
        tmp_path,
        """
        from agents import Runner
        from shared import billing, store

        def answer(question, billing):
            return Runner.run_sync(billing, question, session=store)
        """,
    )
    snapshot = collect(tmp_path)
    assert not edge_pairs(snapshot, EdgeKind.READS_MEMORY)
    assert f"agent/{tmp_path.name}/Billing.reads_memory" in gap_reasons(snapshot)


@pytest.mark.parametrize(
    "unknown_run",
    [
        "Runner.run_sync(agent, question, session=EVERYONE)",
        "Runner.run_sync(agent, question, conversation_id=chat)",
        "Runner.run_sync(agent, question, **options)",
        "AGENTS[name].as_tool(session=EVERYONE)",
    ],
)
def test_a_run_of_an_unknown_agent_that_sets_memory_keeps_the_gaps_of_every_agent(
    tmp_path: Path, unknown_run: str
) -> None:
    write(
        tmp_path,
        f"""
        from agents import Agent, Runner, SQLiteSession

        EVERYONE = SQLiteSession("all", "chats.db")
        triage = Agent(name="Triage")
        Runner.run_sync(triage, "hi", session=SQLiteSession("t", "t.db"))

        def run_any(agent, question, name, chat, options):
            return {unknown_run}
        """,
    )
    snapshot = collect(tmp_path)
    assert f"agent/{tmp_path.name}/Triage.reads_memory" in gap_reasons(snapshot)


def test_a_run_of_an_unknown_agent_without_memory_keeps_nothing(tmp_path: Path) -> None:
    snapshot, _ = only_memory(
        tmp_path,
        """
        from agents import Agent, Runner, SQLiteSession

        triage = Agent(name="Triage")
        Runner.run_sync(triage, "hi", session=SQLiteSession("t", "t.db"))

        def run_any(agent, question):
            return Runner.run_sync(agent, question)
        """,
    )
    assert f"agent/{tmp_path.name}/Triage.reads_memory" not in gap_reasons(snapshot)
