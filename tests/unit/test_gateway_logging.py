"""Gateway data event logging sets call_logging of gateway tools and, through a manifest link,
audit_logging of AgentCore runtimes (specs/aws-logging.md, AgentCore runtimes)."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from test_agentcore import MCP_SERVER, SUPPORT, gateway, runtime, target
from test_bedrock_account import (
    ACCOUNT,
    CANARY,
    REGION,
    TRAIL_ARN,
    WHEN,
    Account,
    deny_describe,
    trail,
)

from wardscape.collectors.bedrock_account import (
    EVENT_DATA_STORE,
    MAY_EXCLUDE,
    NO_CALLER,
    RUNTIME_TOOL_CALLS,
)
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.supplement import DISAGREE, supplement
from wardscape.engine import analyze
from wardscape.model.finding import Status
from wardscape.model.nodes import Agent, Tool
from wardscape.model.snapshot import Snapshot

TOOL = f"tool/{REGION}/crm-gw/crm"
GATEWAY_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:gateway/crm-gw"


def selector(resource_type: str, *extra: dict[str, Any]) -> dict[str, Any]:
    return {
        "Name": resource_type,
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [resource_type]},
            *extra,
        ],
    }


RUNTIMES = selector("AWS::BedrockAgentCore::Runtime")
GATEWAYS = selector("AWS::BedrockAgentCore::Gateway")


def collect(
    selectors: list[dict[str, Any]], authorizer: str = "CUSTOM_JWT", stores: tuple[str, ...] = ()
) -> Snapshot:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)], authorizer=authorizer)
    account.trails([trail()])
    account.selectors(TRAIL_ARN, selectors)
    account.status(TRAIL_ARN, True)
    account.stores(*stores)
    return account.collect()


def collect_without_stores_call(
    selectors: list[dict[str, Any]], authorizer: str = "CUSTOM_JWT"
) -> Snapshot:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)], authorizer=authorizer)
    account.trails([trail()])
    account.selectors(TRAIL_ARN, selectors)
    account.status(TRAIL_ARN, True)
    return account.collect()


def link(tmp_path: Path, collected: Snapshot, **runtime_entry: Any) -> Snapshot:
    tools: list[dict[str, str] | str] = runtime_entry.pop(
        "tools", [{f"{REGION}/crm-gw/crm": "none"}]
    )
    extra_tools: dict[str, dict[str, Any]] = {
        (next(iter(item)) if isinstance(item, dict) else item): {} for item in tools
    }
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "agents": {f"{REGION}/support_agent-AbC123": {"tools": tools, **runtime_entry}},
                "tools": extra_tools,
            }
        )
    )
    return supplement(collected, ManifestCollector(path).collect())


def node(snapshot: Snapshot, node_id: str) -> Any:
    return next(item for item in snapshot.nodes if item.id == node_id)


def gaps(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def rule_status(snapshot: Snapshot) -> Status:
    report = analyze(snapshot)
    return next(
        finding.status
        for finding in report.findings
        if finding.rule_id == "agent_without_audit_logging" and finding.resource_id == SUPPORT
    )


@pytest.mark.parametrize("authorizer", ["CUSTOM_JWT", "AWS_IAM", "AUTHENTICATE_ONLY"])
def test_s1a_authorizers_that_name_callers_give_logged_tools(authorizer: str) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS], authorizer=authorizer)
    assert node(collected, TOOL).call_logging is True
    assert f"{TOOL}.call_logging" not in gaps(collected)


@pytest.mark.parametrize("denied", [False, True], ids=["may exclude", "denied"])
def test_s1b_unclear_coverage_of_the_gateway_is_unknown_with_its_reason(
    tmp_path: Path, denied: bool
) -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)])
    if denied:
        deny_describe(account)
        reason = "DescribeTrails failed: AccessDeniedException"
    else:
        narrower = selector(
            "AWS::BedrockAgentCore::Gateway",
            {"Field": "resources.ARN", "StartsWith": [GATEWAY_ARN + "/more"]},
        )
        account.trails([trail()])
        account.selectors(TRAIL_ARN, [RUNTIMES, narrower])
        account.status(TRAIL_ARN, True)
        reason = MAY_EXCLUDE
    collected = account.collect()
    assert node(collected, TOOL).call_logging is None
    assert gaps(collected)[f"{TOOL}.call_logging"] == reason
    merged = link(tmp_path, collected)
    assert node(merged, SUPPORT).audit_logging is None
    assert rule_status(merged) is Status.UNKNOWN


def test_s1_both_recorded_and_linked_makes_the_runtime_logged(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    tool = node(collected, TOOL)
    assert isinstance(tool, Tool) and tool.call_logging is True
    merged = link(tmp_path, collected)
    agent = node(merged, SUPPORT)
    assert isinstance(agent, Agent) and agent.audit_logging is True
    assert f"{SUPPORT}.tool_call_logging" not in gaps(merged)
    assert f"{SUPPORT}.audit_logging" not in gaps(merged)
    assert rule_status(merged) is Status.PASS
    assert CANARY not in merged.model_dump_json()


def test_s2_unrecorded_gateway_makes_the_linked_runtime_not_logged(tmp_path: Path) -> None:
    collected = collect([RUNTIMES])
    assert node(collected, TOOL).call_logging is False
    merged = link(tmp_path, collected)
    assert node(merged, SUPPORT).audit_logging is False
    assert rule_status(merged) is Status.FAIL


def test_s3_without_a_manifest_the_runtime_stays_unknown(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    assert node(collected, SUPPORT).audit_logging is None
    assert gaps(collected)[f"{SUPPORT}.tool_call_logging"] == RUNTIME_TOOL_CALLS
    assert rule_status(collected) is Status.UNKNOWN


def test_s4_gateway_without_authentication_is_unknown(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS], authorizer="NONE")
    assert node(collected, TOOL).call_logging is None
    assert gaps(collected)[f"{TOOL}.call_logging"] == NO_CALLER
    merged = link(tmp_path, collected)
    assert node(merged, SUPPORT).audit_logging is None
    assert f"{SUPPORT}.tool_call_logging" in gaps(merged)
    assert rule_status(merged) is Status.UNKNOWN


def test_s5_event_data_store_makes_an_unrecorded_gateway_unknown(tmp_path: Path) -> None:
    collected = collect([RUNTIMES], stores=("lake",))
    assert node(collected, TOOL).call_logging is None
    assert gaps(collected)[f"{TOOL}.call_logging"] == EVENT_DATA_STORE
    merged = link(tmp_path, collected)
    assert node(merged, SUPPORT).audit_logging is None


def test_s6_manifest_true_against_an_unrecorded_gateway_disagrees(tmp_path: Path) -> None:
    collected = collect([RUNTIMES])
    merged = link(tmp_path, collected, audit_logging=True)
    assert node(merged, SUPPORT).audit_logging is None
    assert gaps(merged)[f"{SUPPORT}.audit_logging"] == DISAGREE


def test_s6b_manifest_true_with_a_recorded_gateway_agrees(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    merged = link(tmp_path, collected, audit_logging=True)
    assert node(merged, SUPPORT).audit_logging is True
    assert f"{SUPPORT}.audit_logging" not in gaps(merged)


def test_s7_a_tool_outside_any_gateway_keeps_the_runtime_unknown(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    merged = link(tmp_path, collected, tools=[f"{REGION}/crm-gw/crm", "local-search"])
    assert node(merged, SUPPORT).audit_logging is None
    assert f"{SUPPORT}.tool_call_logging" in gaps(merged)


def test_s7b_a_manifest_can_state_the_logging_of_its_own_tool(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "agents": {
                    f"{REGION}/support_agent-AbC123": {
                        "tools": [f"{REGION}/crm-gw/crm", "local-search"]
                    }
                },
                "tools": {
                    f"{REGION}/crm-gw/crm": {},
                    "local-search": {
                        "call_logging": True,
                        "reads": [],
                        "writes": [],
                        "sends_to": [],
                    },
                },
            }
        )
    )
    merged = supplement(collected, ManifestCollector(path).collect())
    assert node(merged, SUPPORT).audit_logging is True


def test_s8_unrecorded_invocations_stay_not_logged_whatever_the_gateway(tmp_path: Path) -> None:
    collected = collect([GATEWAYS])
    assert node(collected, SUPPORT).audit_logging is False
    assert node(collected, TOOL).call_logging is True
    merged = link(tmp_path, collected)
    assert node(merged, SUPPORT).audit_logging is False


def test_s9_event_name_and_arn_filters_that_keep_the_gateway_cover_it() -> None:
    narrowed = selector(
        "AWS::BedrockAgentCore::Gateway",
        {"Field": "eventName", "Equals": ["InvokeGateway"]},
        {"Field": "resources.ARN", "StartsWith": [GATEWAY_ARN]},
    )
    collected = collect_without_stores_call([RUNTIMES, narrowed])
    assert node(collected, TOOL).call_logging is True


def test_s10_a_filter_for_another_gateway_leaves_this_one_unrecorded() -> None:
    other = selector(
        "AWS::BedrockAgentCore::Gateway",
        {"Field": "resources.ARN", "StartsWith": [GATEWAY_ARN.replace("crm-gw", "hr-gw")]},
    )
    collected = collect([RUNTIMES, other])
    assert node(collected, TOOL).call_logging is False


def test_s11_an_empty_tool_list_leaves_only_the_invocations(tmp_path: Path) -> None:
    collected = collect_without_stores_call([RUNTIMES, GATEWAYS])
    merged = link(tmp_path, collected, tools=[])
    assert node(merged, SUPPORT).audit_logging is True
