"""Intent: the Step E request for a CycloneDX AI bill of materials (docs/specs/cyclonedx-bom.md)."""

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from wardscape.cli import app

MANIFEST = """\
version: 1
last_reviewed: 2026-01-01
tools:
  create-ticket: {origin: third_party}
agents:
  triage:
    delegates_to: [reviewer]
    writes_memory: [case-notes]
  reviewer: {}
mcp_servers:
  tickets:
    origin: third_party
    transport: remote
    caller_authentication: false
    provides: [create-ticket]
agent_memory:
  case-notes:
    scope: shared
"""
runner = CliRunner()


def export(tmp_path: Path, text: str = MANIFEST) -> dict[str, Any]:
    path = tmp_path / "wardscape.yaml"
    path.write_text(text)
    result = runner.invoke(app, ["bom", str(path)])
    assert result.exit_code == 0, result.output
    document: dict[str, Any] = json.loads(result.stdout)
    return document


def test_servers_are_services_and_memory_is_data(tmp_path: Path) -> None:
    document = export(tmp_path)
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.6"
    (service,) = document["services"]
    assert service["bom-ref"] == "mcp/tickets"
    assert service["authenticated"] is False
    types = {item["bom-ref"]: item["type"] for item in document["components"]}
    assert types["memory/case-notes"] == "data"
    assert types["agent/triage"] == "application"


def test_a_tool_depends_on_its_server_and_an_agent_on_what_it_uses(tmp_path: Path) -> None:
    dependencies = {item["ref"]: item["dependsOn"] for item in export(tmp_path)["dependencies"]}
    assert dependencies["tool/create-ticket"] == ["mcp/tickets"]
    assert dependencies["agent/triage"] == ["agent/reviewer", "memory/case-notes"]


def test_unknown_attributes_are_left_out(tmp_path: Path) -> None:
    document = export(tmp_path)
    memory = next(i for i in document["components"] if i["bom-ref"] == "memory/case-notes")
    names = {item["name"] for item in memory["properties"]}
    assert names == {"wardscape:kind", "wardscape:scope"}


def test_the_same_snapshot_gives_the_same_document(tmp_path: Path) -> None:
    assert export(tmp_path) == export(tmp_path)


def test_a_gap_marks_the_document_incomplete(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot.json"
    example = Path(__file__).parents[2] / "examples/fleet-finance/vulnerable.json"
    data = json.loads(example.read_text())
    data["gaps"] = [{"scope": "agent/x", "reason": "unreadable"}]
    snapshot.write_text(json.dumps(data))
    result = runner.invoke(app, ["bom", str(snapshot)])
    document = json.loads(result.stdout)
    assert document["compositions"][0]["aggregate"] == "incomplete"
    assert {"name": "wardscape:collection-gaps", "value": "1"} in document["metadata"]["properties"]


def test_an_unreadable_file_exits_with_2(tmp_path: Path) -> None:
    result = runner.invoke(app, ["bom", str(tmp_path / "missing.json")])
    assert result.exit_code == 2
    assert "error:" in result.stderr
