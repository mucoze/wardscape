"""Harness-backed runtimes linked to the tools of their gateways, against botocore's model.

Intent: docs/specs/harness-gateway-links.md. No test calls AWS; Stubber rejects a request or a
response that does not match the model of bedrock-agentcore-control.
"""

from typing import Any

import pytest
from test_agentcore import (
    GATEWAY_ARN,
    GW,
    MCP_SERVER,
    REGION,
    answer,
    edges,
    gaps,
    gateway,
    runtime,
    target,
    tool,
)
from test_bedrock_account import ACCOUNT, CANARY, WHEN, Account

from wardscape.collectors.bedrock import (
    HARNESS_NO_RUNTIME,
    HARNESS_TOOLS,
    RUNTIME_MEMORY,
    RUNTIME_TOOLS,
)
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import Provenance, ToolOrigin
from wardscape.model.snapshot import Snapshot

CANARY_OTHER = "CANARY-runtime-name"
HARNESS_ID = "support_bot-AbC1234567"
RUNTIME_ID = "harness_support_bot-ZyX9876543"
AGENT = f"agent/{REGION}/{RUNTIME_ID}"
HARNESS_KEY = f"{REGION}/{HARNESS_ID}"
HARNESS_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:harness/{HARNESS_ID}"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{RUNTIME_ID}"


def gateway_tool(name: str = "crm", arn: str = GATEWAY_ARN) -> dict[str, Any]:
    return {
        "type": "agentcore_gateway",
        "name": name,
        "config": {
            "agentCoreGateway": {
                "gatewayArn": arn,
                "outboundAuth": {
                    "oauth": {
                        "providerArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:{CANARY}",
                        "scopes": [CANARY],
                        "customParameters": {CANARY: CANARY},
                        "defaultReturnUrl": f"https://{CANARY}.example.com",
                    }
                },
            }
        },
    }


def remote_mcp(name: str = "exa") -> dict[str, Any]:
    return {
        "type": "remote_mcp",
        "name": name,
        "config": {
            "remoteMcp": {
                "url": f"https://{CANARY}.example.com/mcp",
                "headers": {"Authorization": CANARY},
                "outboundAuth": {"awsIam": {"service": CANARY, "region": CANARY}},
            }
        },
    }


def inline_function(name: str = "approve") -> dict[str, Any]:
    return {
        "type": "inline_function",
        "name": name,
        "config": {
            "inlineFunction": {"description": CANARY, "inputSchema": {"json": {"a": CANARY}}}
        },
    }


def harness(
    account: Account,
    tools: list[dict[str, Any]],
    allowed: list[str] | None = None,
    runtime_id: str | None = RUNTIME_ID,
    deny: str | None = None,
    get: bool = True,
) -> None:
    """Queue ListHarnesses and GetHarness, after runtime() and gateway(). Every dropped field holds
    the canary."""
    account.harnesses_queued = True
    summary = {
        "harnessId": HARNESS_ID,
        "harnessName": "support_bot",
        "arn": HARNESS_ARN,
        "status": "READY",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "harnessVersion": "3",
    }
    if answer(account, deny, "list_harnesses", {"harnesses": [summary]}, {}):
        return
    if not get:
        return
    detail: dict[str, Any] = {
        **summary,
        "executionRoleArn": f"arn:aws:iam::{ACCOUNT}:role/{CANARY}",
        "model": {"bedrockModelConfig": {"modelId": CANARY, "additionalParams": {"k": CANARY}}},
        "systemPrompt": [{"text": CANARY}],
        "tools": tools,
        "skills": [{"git": {"url": f"https://{CANARY}.example.com", "path": CANARY}}],
        "truncation": {"strategy": "sliding_window"},
        "environmentVariables": {"API_TOKEN": CANARY},
        "memory": {"disabled": {}},
        "hooks": [],
    }
    # The model requires the list and the environment; an empty list is the default.
    detail["allowedTools"] = allowed or []
    environment: dict[str, Any] = {
        "lifecycleConfiguration": {},
        "networkConfiguration": {
            "networkMode": "VPC",
            "networkModeConfig": {"securityGroups": [CANARY], "subnets": [CANARY]},
        },
    }
    if runtime_id:
        environment |= {
            "agentRuntimeArn": RUNTIME_ARN,
            "agentRuntimeId": runtime_id,
            "agentRuntimeName": CANARY_OTHER,
        }
    detail["environment"] = {"agentCoreRuntimeEnvironment": environment}
    answer(account, deny, "get_harness", {"harness": detail}, {"harnessId": HARNESS_ID})


def collect(
    tools: list[dict[str, Any]],
    allowed: list[str] | None = None,
    listed: bool = False,
    targets: tuple[str, ...] = ("crm", "billing"),
    runtime_id: str | None = RUNTIME_ID,
) -> Snapshot:
    """A gateway `crm-gw` and a harness; `listed` puts its runtime in ListAgentRuntimes."""
    account = Account()
    if listed:
        runtime(account, (RUNTIME_ID, {}))
    else:
        runtime(account)
        account.has_runtime = True
    gateway(account, "crm-gw", [target(name, MCP_SERVER) for name in targets])
    harness(account, tools, allowed, runtime_id)
    return account.collect()


def invoked(snapshot: Snapshot) -> set[str]:
    return {end for start, end in edges(snapshot, EdgeKind.CAN_INVOKE) if start == AGENT}


@pytest.mark.parametrize("listed", [False, True], ids=["added by the harness", "also listed"])
def test_gateway_tool_links_the_runtime_to_every_target_without_a_manifest(listed: bool) -> None:
    # Intent: the goal, a harness-backed runtime has gateway tool paths without a manifest, and
    # whether ListAgentRuntimes returns its runtime does not change the agent.
    snapshot = collect([gateway_tool()], listed=listed)
    assert invoked(snapshot) == {f"{GW}/crm", f"{GW}/billing"}
    assert {edge.provenance for edge in snapshot.edges if edge.kind is EdgeKind.CAN_INVOKE} == {
        Provenance.OBSERVED
    }
    assert [node.id for node in snapshot.nodes if node.id == AGENT] == [AGENT]
    reasons = gaps(snapshot)
    assert f"{GW}/crm.callers" not in reasons and f"{GW}/billing.callers" not in reasons
    # The tools of the harness may be replaced per call, so the agent does not claim completeness.
    assert reasons[f"{AGENT}.tools"] == HARNESS_TOOLS != RUNTIME_TOOLS


def test_a_harness_adds_the_agent_of_a_runtime_that_is_not_listed() -> None:
    # Intent: the goal; the name is the harness name, never a name from the dropped fields.
    snapshot = collect([gateway_tool()])
    agent = next(node for node in snapshot.nodes if node.id == AGENT)
    assert agent.name == "support_bot"
    assert not any(
        edge.kind is EdgeKind.RUNS_AS and edge.source == AGENT for edge in snapshot.edges
    )
    assert f"{AGENT}.identity" in gaps(snapshot)
    # The memory of the harness is not read, so the runtime it adds keeps the memory gaps.
    assert gaps(snapshot)[f"{AGENT}.reads_memory"] == RUNTIME_MEMORY
    assert gaps(snapshot)[f"{AGENT}.writes_memory"] == RUNTIME_MEMORY


@pytest.mark.parametrize(
    ("allowed", "expected"),
    [
        (None, {"crm", "billing"}),
        ([], {"crm", "billing"}),
        (["*"], {"crm", "billing"}),
        (["read", "@crm"], {"crm", "billing"}),
        (["@crm/*"], {"crm", "billing"}),
        (["@c*/*"], {"crm", "billing"}),
        (["@crm/crm___*"], {"crm"}),
        (["@crm/crm___*", "@crm/billing___*", "shell"], {"crm", "billing"}),
        (["@crm/missing___*"], set[str]()),
        (["shell", "@builtin", "@other", "@other/x___y"], set[str]()),
    ],
)
def test_allowed_tools_narrow_only_where_a_selector_names_whole_targets(
    allowed: list[str] | None, expected: set[str]
) -> None:
    # Intent: the goal's narrowing rule, with no gap when the harness excludes the gateway.
    snapshot = collect([gateway_tool()], allowed)
    assert invoked(snapshot) == {f"{GW}/{name}" for name in expected}
    assert f"harness/{HARNESS_KEY}.tools" not in gaps(snapshot)


@pytest.mark.parametrize(
    "allowed",
    [
        ["@crm/crm___Lookup"],
        ["@crm/crm___Look*"],
        ["@crm/cr*___*"],
        ["@crm/read_*"],
        ["@*/crm___Lookup"],
        ["@cr*"],
        ["@crm/crm___*", "@crm/billing___Pay"],
    ],
)
def test_any_other_selector_links_none_of_the_gateway_and_keeps_a_gap(allowed: list[str]) -> None:
    # Intent: the goal, a selector that names part of a target links none of that gateway's tools.
    snapshot = collect([gateway_tool()], allowed)
    assert invoked(snapshot) == set()
    assert gaps(snapshot)[f"harness/{HARNESS_KEY}.tools"] == (
        "allowedTools names part of a target of gateway tool crm"
    )
    assert f"{GW}/crm.callers" in gaps(snapshot)


def test_a_gateway_that_was_not_collected_links_nothing_and_is_a_gap() -> None:
    # Intent: the goal, a gatewayArn that is not a collected gateway adds no edge.
    other = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:gateway/elsewhere-0123456789"
    snapshot = collect([gateway_tool(arn=other)])
    assert invoked(snapshot) == set()
    assert gaps(snapshot)[f"harness/{HARNESS_KEY}.tools"] == (
        "the gateway of tool crm is not collected"
    )


def test_two_gateway_tools_of_one_harness_each_follow_their_own_selectors() -> None:
    # Intent: the goal; `@name` is the configured tool's name, not the gateway's.
    snapshot = collect(
        [gateway_tool("crm"), gateway_tool("also")],
        ["@crm/billing___*", "@also"],
        targets=("billing",),
    )
    assert invoked(snapshot) == {f"{GW}/billing"}


def test_remote_mcp_tool_is_third_party_and_keeps_none_of_its_connection() -> None:
    # Intent: the goal, remote_mcp tools become third_party tools as MCP server targets do.
    snapshot = collect([remote_mcp()])
    tool_id = f"tool/{HARNESS_KEY}/exa"
    assert tool(snapshot, tool_id).origin is ToolOrigin.THIRD_PARTY
    assert (AGENT, tool_id) in edges(snapshot, EdgeKind.CAN_INVOKE)
    assert {f"{tool_id}.{field}" for field in ("reads", "writes", "sends_to", "effect")} <= set(
        gaps(snapshot)
    )


def test_remote_mcp_tool_that_allowed_tools_excludes_is_not_a_tool() -> None:
    # Intent: the goal; the harness cannot call what its selectors leave out.
    snapshot = collect([remote_mcp()], ["shell"])
    assert not any(node.id.startswith(f"tool/{HARNESS_KEY}") for node in snapshot.nodes)


def test_other_tool_types_give_a_gap_that_names_them() -> None:
    # Intent: the goal, other tool types give a gap and add no tool.
    other: dict[str, Any] = {
        "type": "agentcore_browser",
        "name": "web",
        "config": {"agentCoreBrowser": {}},
    }
    snapshot = collect([inline_function(), other, gateway_tool()])
    assert gaps(snapshot)[f"harness/{HARNESS_KEY}.tools"] == (
        "the tool approve of type inline_function is not mapped; "
        "the tool web of type agentcore_browser is not mapped"
    )
    assert invoked(snapshot) == {f"{GW}/crm", f"{GW}/billing"}


def test_a_tool_of_an_unexpected_shape_is_left_out_and_never_repeated() -> None:
    # Intent: the AGENTS.md rule that collected text is untrusted and errors repeat no input.
    odd = {
        "type": "inline_function",
        "name": f"bad name {CANARY}!",
        "config": inline_function()["config"],
    }
    unknown = {"type": f"new_type_{CANARY}", "name": "n", "config": inline_function()["config"]}
    snapshot = collect([odd, unknown, gateway_tool()])
    assert gaps(snapshot)[f"harness/{HARNESS_KEY}.tools"] == (
        "a tool has a name of an unexpected shape; the tool n has a type that is not known"
    )
    assert CANARY not in snapshot.model_dump_json()


def test_a_runtime_id_of_an_unexpected_shape_adds_no_agent() -> None:
    # Intent: the AGENTS.md rule that collected text is untrusted; the link needs a usable id.
    snapshot = collect([gateway_tool()], runtime_id=f"bad id {CANARY}")
    assert invoked(snapshot) == set()
    assert gaps(snapshot)[f"harness/{HARNESS_KEY}.tools"] == HARNESS_NO_RUNTIME
    assert AGENT not in {node.id for node in snapshot.nodes}


@pytest.mark.parametrize(
    ("operation", "scope"),
    [
        ("list_harnesses", f"region/{REGION}.harnesses"),
        ("get_harness", f"harness/{HARNESS_KEY}.tools"),
    ],
)
def test_denied_call_is_a_gap_that_names_the_operation_and_the_code(
    operation: str, scope: str
) -> None:
    # Intent: the goal, a denied call gives a gap naming the operation and code, never the message.
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)])
    harness(account, [gateway_tool()], deny=operation)
    snapshot = account.collect()
    name = {"list_harnesses": "ListHarnesses", "get_harness": "GetHarness"}[operation]
    assert gaps(snapshot)[scope] == f"{name} failed: AccessDeniedException"
    assert invoked(snapshot) == set()
    assert CANARY not in snapshot.model_dump_json()
    assert f"{GW}/crm" in {node.id for node in snapshot.nodes}


def test_a_harness_counts_towards_the_limit() -> None:
    # Intent: spec item 8; the run stops at the limit and says so.
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [])
    harness(account, [gateway_tool()], get=False)
    snapshot = account.collect(max_resources=1)
    assert AGENT not in {node.id for node in snapshot.nodes}
    assert "region.limit" in gaps(snapshot)


def test_canary_values_in_every_dropped_field_never_reach_the_snapshot() -> None:
    # Intent: the goal's canary proof: prompt, headers, URL, environment variables, inline
    # schemas, skills, model settings and the runtime name hold a value that no output keeps.
    snapshot = collect([gateway_tool(), remote_mcp(), inline_function()], ["*"], listed=False)
    text = snapshot.model_dump_json()
    assert CANARY not in text and CANARY_OTHER not in text
    assert ACCOUNT not in text
