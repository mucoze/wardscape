"""Tests for `wardscape mcp-tools` and its stdio client (docs/adr/0014).

The server is tests/unit/mcp_stub/server.py, a local stdio server in the behaviours that the goal
names: the 2026-07-28 era, the initialize fallback, pages, a silent server, one that exits and one
that floods its output. Its tools hold a canary in every field that must be dropped.
"""

import json
import os
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import wardscape.mcp_client as mcp_client
from wardscape.cli import app
from wardscape.collectors.base import CollectionError
from wardscape.collectors.project import ProjectCollector
from wardscape.mcp_client import list_tools
from wardscape.model.nodes import Tool, ToolEffect

STUB = Path(__file__).parent / "mcp_stub" / "server.py"
CANARY = "CANARY-5e2c"
runner = CliRunner()


def server(mode: str) -> list[str]:
    return [sys.executable, str(STUB), mode]


@pytest.fixture
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "received.jsonl"
    monkeypatch.setenv("WARD_STUB_LOG", str(path))
    return path


def received(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text().splitlines()]


def methods(log: Path) -> list[str]:
    return [entry["method"] for entry in received(log) if entry["method"]]


KEPT = [
    {"name": "get_ticket", "annotations": {"readOnlyHint": True}},
    {"name": "update_ticket", "annotations": {"readOnlyHint": False, "destructiveHint": False}},
    {"name": "delete_ticket"},
    {"name": "send_ticket", "annotations": {"destructiveHint": True}},
]


def test_modern_server_is_asked_with_the_version_in_meta(log: Path) -> None:
    assert list_tools(server("modern")) == KEPT
    sent = received(log)
    assert [entry["method"] for entry in sent] == ["server/discover", "tools/list"]
    for entry in sent:
        meta = entry["params"]["_meta"]
        assert meta["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"


def test_unsupported_version_error_picks_a_listed_version(log: Path) -> None:
    assert list_tools(server("unsupported")) == KEPT
    versions = [
        entry["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
        for entry in received(log)
    ]
    assert versions == ["2026-07-28", "2026-09-01", "2026-09-01"]


def test_unsupported_error_listing_only_old_versions_falls_back_to_initialize(log: Path) -> None:
    assert list_tools(server("unsupported-old")) == KEPT
    assert methods(log) == [
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]


def test_an_error_on_the_probe_restarts_with_initialize(log: Path) -> None:
    assert list_tools(server("legacy")) == KEPT
    sent = received(log)
    assert [entry["method"] for entry in sent] == [
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert sent[1]["params"]["protocolVersion"] == "2025-11-25"
    assert "_meta" not in sent[3]["params"]


def test_a_server_silent_on_the_probe_that_closes_on_initialize_is_restarted(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_client, "PROBE_SECONDS", 0.5)
    assert list_tools(server("april2025")) == KEPT
    assert methods(log) == [
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]


def test_pages_are_followed_until_there_is_no_cursor(log: Path) -> None:
    assert list_tools(server("paged")) == KEPT
    cursors = [
        entry["params"].get("cursor") for entry in received(log) if entry["method"] == "tools/list"
    ]
    assert cursors == [None, "1", "2", "3"]


def test_endless_pages_stop_at_the_cap(log: Path) -> None:
    with pytest.raises(CollectionError, match="pages"):
        list_tools(server("endless"))
    asked = [entry for entry in received(log) if entry["method"] == "tools/list"]
    assert len(asked) == mcp_client.MAX_PAGES


def test_a_silent_server_is_given_up_on_within_the_total_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid_file = tmp_path / "pid"
    monkeypatch.setenv("WARD_STUB_PID", str(pid_file))
    monkeypatch.setattr(mcp_client, "PROBE_SECONDS", 0.3)
    monkeypatch.setattr(mcp_client, "TOTAL_SECONDS", 1.5)
    started = time.monotonic()
    with pytest.raises(CollectionError, match="did not answer in time"):
        list_tools(server("silent"))
    assert time.monotonic() - started < 5


def test_a_server_that_exits_is_an_error_without_its_output() -> None:
    with pytest.raises(CollectionError) as caught:
        list_tools(server("exits"))
    assert str(caught.value) == "the server did not answer in time or closed its output"


def test_a_missing_command_does_not_repeat_it() -> None:
    with pytest.raises(CollectionError) as caught:
        list_tools(["/nonexistent/CANARY-5e2c"])
    assert CANARY not in str(caught.value)


def test_a_line_without_end_is_cut_off_at_the_line_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_client, "MAX_LINE_BYTES", 100_000)
    with pytest.raises(CollectionError, match="longer than 100000 bytes"):
        list_tools(server("flood"))


def test_many_short_lines_are_cut_off_at_the_total_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_client, "MAX_TOTAL_BYTES", 2_000_000)
    started = time.monotonic()
    with pytest.raises(CollectionError, match="more than 2000000 bytes"):
        list_tools(server("flood-lines"))
    assert time.monotonic() - started < 10


def test_a_server_that_never_reads_its_input_ends_within_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_client, "PROBE_SECONDS", 1.0)
    monkeypatch.setattr(mcp_client, "TOTAL_SECONDS", 3.0)
    started = time.monotonic()
    with pytest.raises(CollectionError, match="did not answer in time"):
        list_tools(server("no-read"))
    assert time.monotonic() - started < 8


def test_requests_from_the_server_get_errors_and_tools_call_is_never_sent(log: Path) -> None:
    assert list_tools(server("requests")) == KEPT
    answers = {entry["id"]: entry["error"] for entry in received(log) if entry["method"] is None}
    assert answers == {"s1": True, "s2": True, "s3": False}
    assert "tools/call" not in methods(log)


def test_the_whole_process_group_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid_file = tmp_path / "pid"
    monkeypatch.setenv("WARD_STUB_PID", str(pid_file))
    monkeypatch.setattr(mcp_client, "PROBE_SECONDS", 1.0)
    monkeypatch.setattr(mcp_client, "TOTAL_SECONDS", 2.0)
    with pytest.raises(CollectionError):
        list_tools(server("grandchild"))
    assert not alive(int(pid_file.read_text()))


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A child of this test that was killed stays a zombie until its parent reaps it.
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        # init reaped the zombie between the kill and the read; the read of a process that
        # has just exited can fail with ESRCH, which Python raises as ProcessLookupError.
        return False


def test_alive_is_false_when_the_process_is_reaped_after_the_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def signal_delivered(pid: int, sig: int) -> None:
        return None

    monkeypatch.setattr(os, "kill", signal_delivered)
    assert not alive(2**22 + 12345)


def test_alive_is_false_when_the_proc_read_fails_after_the_process_exits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def signal_delivered(pid: int, sig: int) -> None:
        return None

    def read_refused(self: Path, *args: object, **kwargs: object) -> str:
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(os, "kill", signal_delivered)
    monkeypatch.setattr(Path, "read_text", read_refused)
    assert not alive(2**22 + 12345)


def test_command_writes_only_names_and_hints_and_collect_reads_it(tmp_path: Path) -> None:
    saved = tmp_path / "tickets.json"
    result = runner.invoke(
        app, ["mcp-tools", "--name", "tickets", "-o", str(saved), "--", *server("modern")]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(saved.read_text()) == {"tools": KEPT}
    assert CANARY not in saved.read_text()

    lists = tmp_path / "lists"
    lists.mkdir()
    saved.rename(lists / "tickets.json")
    project = tmp_path / "app"
    project.mkdir()
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"tickets": {"command": "tickets-server"}}})
    )
    snapshot = ProjectCollector(
        [project], datetime(2026, 1, 1, tzinfo=UTC), mcp_tools=lists
    ).collect()
    effects = {n.name: n.effect for n in snapshot.nodes if isinstance(n, Tool)}
    assert effects == {
        "get_ticket": ToolEffect.READ,
        "update_ticket": ToolEffect.WRITE,
        "delete_ticket": None,
        "send_ticket": ToolEffect.IRREVERSIBLE,
    }


def test_command_prints_the_list_without_an_output_file() -> None:
    result = runner.invoke(app, ["mcp-tools", "--name", "tickets", "--", *server("modern")])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"tools": KEPT}


def test_a_failure_exits_with_2_and_writes_no_file(tmp_path: Path) -> None:
    saved = tmp_path / "tickets.json"
    result = runner.invoke(
        app, ["mcp-tools", "--name", "tickets", "-o", str(saved), "--", *server("exits")]
    )
    assert result.exit_code == 2
    assert not saved.exists()
    assert CANARY not in result.output


@pytest.mark.parametrize("name", ["../x", "a/b", ".hidden", "", "a b"])
def test_a_name_that_is_not_a_file_name_is_refused(name: str) -> None:
    result = runner.invoke(app, ["mcp-tools", "--name", name, "--", *server("modern")])
    assert result.exit_code == 2


def test_collect_and_scan_start_no_program(tmp_path: Path) -> None:
    marker = tmp_path / "started"
    project = tmp_path / "app"
    project.mkdir()
    command = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"tickets": {"command": command[0], "args": command[1:]}}})
    )
    lists = tmp_path / "lists"
    lists.mkdir()
    snapshot = tmp_path / "snapshot.json"
    collected = runner.invoke(
        app, ["collect", "project", str(project), "--mcp-tools", str(lists), "-o", str(snapshot)]
    )
    assert collected.exit_code == 0, collected.output
    assert runner.invoke(app, ["scan", str(snapshot)]).exit_code in (0, 1)
    assert not marker.exists()


def test_output_directory_gets_name_json_that_collect_reads(tmp_path: Path) -> None:
    lists = tmp_path / "lists"
    lists.mkdir()
    result = runner.invoke(
        app, ["mcp-tools", "--name", "tickets", "-o", str(lists), "--", *server("modern")]
    )
    assert result.exit_code == 0, result.output
    assert json.loads((lists / "tickets.json").read_text()) == {"tools": KEPT}


@pytest.mark.parametrize("ending", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_stops_the_server_group(tmp_path: Path, ending: signal.Signals) -> None:
    pid_file = tmp_path / "pid"
    environment = {**os.environ, "WARD_STUB_PID": str(pid_file)}
    process = subprocess.Popen(  # noqa: S603 - the interpreter running these tests
        [
            sys.executable,
            "-c",
            "from wardscape.cli import app; app()",
            "mcp-tools",
            "--name",
            "x",
            "--",
            *server("grandchild"),
        ],
        env=environment,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 10
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.exists()
        grandchild = int(pid_file.read_text())
        process.send_signal(ending)
        _, stderr = process.communicate(timeout=10)
    finally:
        process.kill()
    assert process.returncode == 130
    assert b"interrupted" in stderr
    assert not alive(grandchild)
