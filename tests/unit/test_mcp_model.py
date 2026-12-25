"""MCP servers, delegation and agent memory in the snapshot and the manifest.

Intent: docs/specs/mcp-delegation-memory.md (step B of phase 2), items 1 to 7.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from wardscape.collectors.base import CollectionError
from wardscape.collectors.manifest import ManifestCollector
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    AgentMemory,
    Approval,
    McpServer,
    McpTransport,
    MemoryScope,
    Provenance,
    Sensitivity,
    TenantIsolation,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

SCHEMA = Path(__file__).parents[2] / "schemas" / "snapshot.schema.json"
HEADER = "version: 1\nlast_reviewed: 2026-01-01\n"


def node(id_: str, kind: str, **attributes: Any) -> dict[str, Any]:
    return {
        "id": id_,
        "name": id_.split("/")[1],
        "kind": kind,
        "provenance": "declared",
        **attributes,
    }


def edge(source: str, target: str, kind: str, **attributes: Any) -> dict[str, Any]:
    return {
        "source": source,
        "target": target,
        "kind": kind,
        "provenance": "declared",
        **attributes,
    }


@pytest.fixture
def estate(vulnerable: dict[str, Any]) -> dict[str, Any]:
    """The fleet-finance example plus a ticket server, a second agent and a shared memory."""
    document = copy.deepcopy(vulnerable)
    document["nodes"] += [
        node(
            "mcp/tickets",
            "mcp_server",
            origin="third_party",
            transport="remote",
            caller_authentication=False,
            version_pinned=False,
        ),
        node("agent/reviewer", "agent"),
        node(
            "memory/case-notes",
            "agent_memory",
            scope="shared",
            tenant_isolation="not_enforced",
            per_user_authorization=False,
            separates_untrusted_content=False,
            sensitivity="confidential",
            retention_limited=False,
        ),
    ]
    document["edges"] += [
        edge("mcp/tickets", "tool/update-credit-terms", "provides"),
        edge(
            "agent/credit-assistant",
            "agent/reviewer",
            "delegates_to",
            approval="human",
            acts_with_caller_identity=False,
        ),
        edge("agent/credit-assistant", "memory/case-notes", "writes_memory"),
        edge("agent/reviewer", "memory/case-notes", "reads_memory"),
    ]
    return document


def test_a_snapshot_states_servers_delegation_and_memory(estate: dict[str, Any]) -> None:
    snapshot = Snapshot.model_validate(estate)
    server = next(item for item in snapshot.nodes if item.id == "mcp/tickets")
    memory = next(item for item in snapshot.nodes if item.id == "memory/case-notes")
    assert isinstance(server, McpServer)
    assert (server.origin, server.transport) == (ToolOrigin.THIRD_PARTY, McpTransport.REMOTE)
    assert server.version_pinned is False
    assert isinstance(memory, AgentMemory)
    assert (memory.scope, memory.tenant_isolation, memory.sensitivity) == (
        MemoryScope.SHARED,
        TenantIsolation.NOT_ENFORCED,
        Sensitivity.CONFIDENTIAL,
    )
    delegation = next(item for item in snapshot.edges if item.kind is EdgeKind.DELEGATES_TO)
    assert delegation.approval is Approval.HUMAN
    assert delegation.acts_with_caller_identity is False


def test_new_attributes_default_to_unknown() -> None:
    server = McpServer(id="mcp/x", name="x", provenance=Provenance.DECLARED)
    memory = AgentMemory(id="memory/x", name="x", provenance=Provenance.DECLARED)
    assert [
        server.origin,
        server.transport,
        server.caller_authentication,
        server.version_pinned,
        memory.scope,
        memory.tenant_isolation,
        memory.per_user_authorization,
        memory.separates_untrusted_content,
        memory.sensitivity,
        memory.retention_limited,
    ] == [None] * 10


@pytest.mark.parametrize(
    ("source", "target", "kind"),
    [
        ("agent/credit-assistant", "tool/update-credit-terms", "provides"),
        ("mcp/tickets", "agent/reviewer", "provides"),
        ("agent/credit-assistant", "tool/update-credit-terms", "delegates_to"),
        ("agent/credit-assistant", "mcp/tickets", "reads_memory"),
        ("tool/update-credit-terms", "memory/case-notes", "writes_memory"),
        ("memory/case-notes", "agent/reviewer", "reads_memory"),
    ],
)
def test_rejects_the_new_relationships_between_wrong_kinds(
    estate: dict[str, Any], source: str, target: str, kind: str
) -> None:
    estate["edges"].append(edge(source, target, kind))
    with pytest.raises(ValidationError, match="cannot connect"):
        Snapshot.model_validate(estate)


def test_a_tool_has_at_most_one_providing_server(estate: dict[str, Any]) -> None:
    estate["nodes"].append(node("mcp/other", "mcp_server"))
    estate["edges"].append(edge("mcp/other", "tool/update-credit-terms", "provides"))
    with pytest.raises(ValidationError, match="more than one providing server"):
        Snapshot.model_validate(estate)


def test_acts_with_caller_identity_is_only_valid_for_delegation(estate: dict[str, Any]) -> None:
    estate["edges"].append(
        edge("agent/reviewer", "memory/case-notes", "writes_memory", acts_with_caller_identity=True)
    )
    with pytest.raises(ValidationError, match="only valid for delegates_to"):
        Snapshot.model_validate(estate)


def test_approval_is_not_valid_for_memory(estate: dict[str, Any]) -> None:
    estate["edges"].append(
        edge("agent/reviewer", "memory/case-notes", "writes_memory", approval="none")
    )
    with pytest.raises(ValidationError, match="only valid for can_invoke and delegates_to"):
        Snapshot.model_validate(estate)


def test_a_delegation_cycle_is_valid(estate: dict[str, Any]) -> None:
    estate["edges"].append(edge("agent/reviewer", "agent/credit-assistant", "delegates_to"))
    Snapshot.model_validate(estate)


@pytest.mark.parametrize(
    ("kind", "attributes"),
    [
        ("mcp_server", {"transport": "carrier_pigeon"}),
        ("mcp_server", {"url": "https://example.test"}),
        ("agent_memory", {"scope": "global"}),
        ("agent_memory", {"entries": ["a"]}),
    ],
)
def test_rejects_invalid_attributes(
    estate: dict[str, Any], kind: str, attributes: dict[str, Any]
) -> None:
    estate["nodes"].append(
        node(f"{'mcp' if kind == 'mcp_server' else 'memory'}/bad", kind, **attributes)
    )
    with pytest.raises(ValidationError):
        Snapshot.model_validate(estate)


def test_a_tool_built_for_0_7_is_refused() -> None:
    older = json.loads(
        (Path(__file__).parents[2] / "examples/fleet-finance/vulnerable.json").read_text()
    )
    older["schema_version"] = "0.7"
    with pytest.raises(ValidationError, match="schema_version"):
        Snapshot.model_validate(older)


def test_the_published_schema_lists_the_new_kinds() -> None:
    schema = json.loads(SCHEMA.read_text())
    assert schema["properties"]["schema_version"]["const"] == "0.8"
    assert {"McpServer", "AgentMemory"} <= schema["$defs"].keys()
    assert {"provides", "delegates_to", "reads_memory", "writes_memory"} <= set(
        schema["$defs"]["EdgeKind"]["enum"]
    )


MANIFEST = (
    HEADER
    + """
tools:
  create-ticket: {origin: third_party}
agents:
  triage:
    delegates_to:
      - reviewer
    reads_memory: [case-notes]
    writes_memory: [case-notes]
  reviewer:
    delegates_to:
      - triage: {approval: human, acts_with_caller_identity: false}
mcp_servers:
  tickets:
    origin: third_party
    transport: remote
    version_pinned: false
    provides: [create-ticket]
agent_memory:
  case-notes:
    scope: shared
    retention_limited: true
"""
)


def collect(tmp_path: Path, text: str = MANIFEST) -> Snapshot:
    path = tmp_path / "wardscape.yaml"
    path.write_text(text)
    return ManifestCollector(path).collect()


def test_a_manifest_states_servers_delegation_and_memory(tmp_path: Path) -> None:
    snapshot = collect(tmp_path)
    found = {(item.source, item.target, item.kind.value): item for item in snapshot.edges}
    assert set(found) == {
        ("mcp/tickets", "tool/create-ticket", "provides"),
        ("agent/triage", "agent/reviewer", "delegates_to"),
        ("agent/reviewer", "agent/triage", "delegates_to"),
        ("agent/triage", "memory/case-notes", "reads_memory"),
        ("agent/triage", "memory/case-notes", "writes_memory"),
    }
    back = found["agent/reviewer", "agent/triage", "delegates_to"]
    assert (back.approval, back.acts_with_caller_identity) == (Approval.HUMAN, False)
    # A plain name leaves both edge attributes unknown.
    plain = found["agent/triage", "agent/reviewer", "delegates_to"]
    assert (plain.approval, plain.acts_with_caller_identity) == (None, None)


def test_the_new_fields_add_no_gaps_when_left_out(tmp_path: Path) -> None:
    fields = [
        "identity: null",
        "inputs: []",
        "knowledge: []",
        "models: []",
        "tools: []",
        "users: []",
    ]
    text = HEADER + "agents:\n  triage:\n" + "".join(f"    {field}\n" for field in fields)
    assert collect(tmp_path, text).gaps == ()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("agents: {a: {delegates_to: [b]}}", "agents.a.delegates_to: 'b' is not defined in agents"),
        (
            "agents: {a: {reads_memory: [m]}}",
            "agents.a.reads_memory: 'm' is not defined in agent_memory",
        ),
        (
            "tools: {t: {}}\nmcp_servers: {s: {provides: [u]}}",
            "mcp_servers.s.provides: 'u' is not defined in tools",
        ),
        (
            "agents: {a: {}, b: {delegates_to: [{a: maybe}]}}",
            "agents.b.delegates_to",
        ),
        (
            "agents: {a: {}, b: {delegates_to: [{a: {memory: x}}]}}",
            "agents.b.delegates_to",
        ),
        ("mcp_servers: {s: {transport: pigeon}}", "mcp_servers.s.transport"),
        ("agent_memory: {m: {url: x}}", "agent_memory.m.url: Extra inputs are not permitted"),
    ],
)
def test_rejects_invalid_new_fields(tmp_path: Path, body: str, expected: str) -> None:
    path = tmp_path / "wardscape.yaml"
    path.write_text(HEADER + body + "\n")
    with pytest.raises(CollectionError, match=expected):
        ManifestCollector(path).collect()
