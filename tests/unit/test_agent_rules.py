"""Rules for outside MCP servers, delegation and agent memory.

Intent: docs/specs/mcp-delegation-memory.md (step D of phase 2) and the maintainer's request to add
rules that flag risky delegation, memory exposure and outside MCP servers. The data is the service
desk example, which states a third-party server, a delegation and a shared memory.
"""

from pathlib import Path
from typing import Any

import pytest

from wardscape.collectors.manifest import ManifestCollector
from wardscape.engine import Report, analyze
from wardscape.model.finding import Finding, Status
from wardscape.model.snapshot import Snapshot

EXAMPLES = Path(__file__).parents[2] / "examples" / "service-desk"
PINNED = "mcp_server_not_pinned"
DELEGATION = "delegation_without_caller_identity"
POISONING = "memory_poisoned_by_untrusted_input"
TENANTS = "memory_without_tenant_isolation"
WRITE_PATH = "untrusted_input_to_business_write"
SERVER = "mcp/remediation-mcp"
MEMORY = "memory/ticket-notes"
HELPDESK, TRIAGE, ANALYSIS = "agent/helpdesk-agent", "agent/triage-agent", "agent/analysis-agent"


@pytest.fixture
def desk() -> dict[str, Any]:
    return ManifestCollector(EXAMPLES / "vulnerable.yaml").collect().model_dump(mode="json")


@pytest.fixture
def hardened_desk() -> dict[str, Any]:
    return ManifestCollector(EXAMPLES / "hardened.yaml").collect().model_dump(mode="json")


def run(data: dict[str, Any]) -> Report:
    return analyze(Snapshot.model_validate(data))


def node(data: dict[str, Any], node_id: str) -> dict[str, Any]:
    return next(item for item in data["nodes"] if item["id"] == node_id)


def edge(data: dict[str, Any], source: str, target: str) -> dict[str, Any]:
    return next(
        item for item in data["edges"] if (item["source"], item["target"]) == (source, target)
    )


def of(report: Report, rule_id: str) -> list[Finding]:
    return [item for item in report.findings if item.rule_id == rule_id]


def status_of(report: Report, rule_id: str) -> Status:
    (finding,) = of(report, rule_id)
    return finding.status


def test_vulnerable_desk_fails_every_rule(desk: dict[str, Any]) -> None:
    report = run(desk)
    assert [status_of(report, rule) for rule in (PINNED, DELEGATION, TENANTS)] == [Status.FAIL] * 3
    assert {item.status for item in of(report, POISONING)} == {Status.FAIL}


def test_hardened_desk_passes_every_rule(hardened_desk: dict[str, Any]) -> None:
    report = run(hardened_desk)
    for rule in (PINNED, DELEGATION, TENANTS):
        assert status_of(report, rule) is Status.PASS
    assert {item.status for item in of(report, POISONING)} == {Status.PASS}


@pytest.mark.parametrize(
    ("pinned", "expected"), [(True, Status.PASS), (False, Status.FAIL), (None, Status.UNKNOWN)]
)
def test_server_pinning(desk: dict[str, Any], pinned: bool | None, expected: Status) -> None:
    node(desk, SERVER)["version_pinned"] = pinned
    assert status_of(run(desk), PINNED) is expected


@pytest.mark.parametrize("origin", ["application", "platform"])
def test_servers_of_the_application_are_not_judged(desk: dict[str, Any], origin: str) -> None:
    node(desk, SERVER)["origin"] = origin
    assert of(run(desk), PINNED) == []


def test_server_of_unknown_origin_is_judged(desk: dict[str, Any]) -> None:
    node(desk, SERVER)["origin"] = None
    finding = of(run(desk), PINNED)[0]
    assert finding.status is Status.FAIL
    assert "not known" in finding.message


def test_server_without_tools_is_not_judged(desk: dict[str, Any]) -> None:
    desk["edges"].remove(edge(desk, SERVER, "tool/remediation-server"))
    assert of(run(desk), PINNED) == []


@pytest.mark.parametrize(
    ("identity", "approval", "expected"),
    [
        (False, "none", Status.FAIL),
        (False, "model", Status.FAIL),
        (None, "none", Status.UNKNOWN),
        (True, "none", Status.PASS),
        (False, "human", Status.PASS),
        (None, "human", Status.PASS),
    ],
)
def test_delegation(
    desk: dict[str, Any], identity: bool | None, approval: str, expected: Status
) -> None:
    link = edge(desk, HELPDESK, ANALYSIS)
    link["acts_with_caller_identity"], link["approval"] = identity, approval
    assert status_of(run(desk), DELEGATION) is expected


def test_delegation_fix_resolves_the_finding(desk: dict[str, Any]) -> None:
    (fix,) = of(run(desk), DELEGATION)[0].fixes
    edge(desk, fix.source or "", fix.node_id)[fix.attribute] = fix.value
    assert status_of(run(desk), DELEGATION) is Status.PASS


def ticket_text_paths(data: dict[str, Any]) -> list[Finding]:
    """Write paths that start at the ticket text and end at the employee directory."""
    return [
        item
        for item in of(run(data), WRITE_PATH)
        if item.resource_id == "system/directory" and item.path[0].node_id == "input/ticket-text"
    ]


def delegate_from_triage(data: dict[str, Any], **attributes: Any) -> None:
    """Triage, which reads the ticket text, hands tasks to the helpdesk agent, which writes.

    The helpdesk agent no longer reads the ticket text itself, so only the delegation can carry it.
    """
    data["edges"] = [
        item
        for item in data["edges"]
        if not (item["source"] == HELPDESK and item["kind"] in ("ingests", "retrieves_from"))
    ]
    data["edges"].append(
        {
            "source": TRIAGE,
            "target": HELPDESK,
            "kind": "delegates_to",
            "provenance": "declared",
            **attributes,
        }
    )


def test_untrusted_input_reaches_a_tool_through_a_delegation(desk: dict[str, Any]) -> None:
    assert len(ticket_text_paths(desk)) == 1
    delegate_from_triage(desk)
    (finding,) = ticket_text_paths(desk)
    assert [step.node_id for step in finding.path[:3]] == ["input/ticket-text", TRIAGE, HELPDESK]


def test_human_approved_delegation_stops_the_path(desk: dict[str, Any]) -> None:
    delegate_from_triage(desk, approval="human")
    assert ticket_text_paths(desk) == []


def test_cyclic_delegation_ends(desk: dict[str, Any]) -> None:
    desk["edges"].append(
        {"source": ANALYSIS, "target": HELPDESK, "kind": "delegates_to", "provenance": "declared"}
    )
    assert {item.status for item in of(run(desk), DELEGATION)} == {Status.FAIL, Status.UNKNOWN}


def test_memory_path_shows_source_writer_and_memory(desk: dict[str, Any]) -> None:
    findings = [item for item in of(run(desk), POISONING) if "Ticket text" in item.message]
    (finding,) = findings
    assert [step.node_id for step in finding.path] == ["input/ticket-text", TRIAGE, MEMORY]
    assert "'Helpdesk agent'" in finding.message


@pytest.mark.parametrize(
    ("separated", "expected"), [(True, Status.PASS), (False, Status.FAIL), (None, Status.UNKNOWN)]
)
def test_memory_poisoning(desk: dict[str, Any], separated: bool | None, expected: Status) -> None:
    node(desk, MEMORY)["separates_untrusted_content"] = separated
    assert {item.status for item in of(run(desk), POISONING)} == {expected}


def test_unknown_trust_of_the_input_is_not_a_pass(desk: dict[str, Any]) -> None:
    node(desk, "input/ticket-text")["trust"] = None
    statuses = {item.status for item in of(run(desk), POISONING)}
    assert Status.PASS not in statuses
    assert Status.UNKNOWN in statuses


def test_trusted_input_is_not_reported_as_poison(desk: dict[str, Any]) -> None:
    for item in desk["nodes"]:
        if item["kind"] == "external_input":
            item["trust"] = "trusted"
    assert of(run(desk), POISONING) == []


def test_session_memory_is_not_judged(desk: dict[str, Any]) -> None:
    node(desk, MEMORY)["scope"] = "session"
    report = run(desk)
    assert of(report, POISONING) == []
    assert of(report, TENANTS) == []


def test_memory_nobody_reads_is_not_judged(desk: dict[str, Any]) -> None:
    desk["edges"].remove(edge(desk, HELPDESK, MEMORY))
    report = run(desk)
    assert of(report, POISONING) == []
    assert of(report, TENANTS) == []


@pytest.mark.parametrize(
    ("isolation", "expected"),
    [("enforced", Status.PASS), ("not_enforced", Status.FAIL), (None, Status.UNKNOWN)],
)
def test_memory_tenant_isolation(
    desk: dict[str, Any], isolation: str | None, expected: Status
) -> None:
    node(desk, MEMORY)["tenant_isolation"] = isolation
    assert status_of(run(desk), TENANTS) is expected


def test_single_tenant_and_public_memory_are_not_judged(desk: dict[str, Any]) -> None:
    node(desk, MEMORY)["tenant_isolation"] = "single_tenant"
    assert of(run(desk), TENANTS) == []
    node(desk, MEMORY)["tenant_isolation"] = "not_enforced"
    node(desk, MEMORY)["sensitivity"] = "public"
    assert of(run(desk), TENANTS) == []


def test_an_unknown_delegation_marks_the_agent_as_not_judged(desk: dict[str, Any]) -> None:
    desk["gaps"].append({"scope": f"{HELPDESK}.delegates_to", "reason": "code not read"})
    assert HELPDESK in run(desk).path_unjudged_agents
