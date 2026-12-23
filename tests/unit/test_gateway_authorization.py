"""A tool that writes or sends and takes calls from anyone is reported
(specs/gateway-authorization.md; the task goal: authorizer NONE fails, a missing type is unknown,
AUTHENTICATE_ONLY does not count, a manifest can state the same)."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from test_agentcore import MCP_SERVER, gateway, runtime, target
from test_bedrock_account import REGION, WHEN, Account

from wardscape.collectors.bedrock import AUTHENTICATE_ONLY_REASON, AUTHORIZER_NOT_STATED
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.supplement import DISAGREE, supplement
from wardscape.engine import analyze
from wardscape.model.finding import Finding, Status
from wardscape.model.nodes import Tool
from wardscape.model.snapshot import Snapshot

TOOL = f"tool/{REGION}/crm-gw/crm"
RULE = "tool_without_caller_authentication"


def collect(authorizer: str) -> Snapshot:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)], authorizer=authorizer)
    return account.collect()


def state(tmp_path: Path, collected: Snapshot, **tool: Any) -> Snapshot:
    """Supplement with a manifest that says what the target does, as AWS records no effect."""
    entry: dict[str, Any] = {"reads": [], "writes": ["crm"], "sends_to": [], **tool}
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "tools": {f"{REGION}/crm-gw/crm": entry},
                "business_systems": {"crm": {"name": "CRM"}},
                "external_destinations": {"mail": {"name": "Customer mail"}},
            }
        )
    )
    return supplement(collected, ManifestCollector(path).collect())


def findings(snapshot: Snapshot) -> list[Finding]:
    return [f for f in analyze(snapshot).findings if f.rule_id == RULE]


def gaps(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def test_gateway_without_authorizer_fails_for_a_write_tool(tmp_path: Path) -> None:
    (result,) = findings(state(tmp_path, collect("NONE")))
    assert (result.status, result.resource_id) == (Status.FAIL, TOOL)
    assert (
        result.message == "'crm', which writes to 'CRM', takes calls from anyone who can reach it."
    )


@pytest.mark.parametrize("authorizer", ["CUSTOM_JWT", "AWS_IAM"])
def test_every_other_listed_authorizer_passes(tmp_path: Path, authorizer: str) -> None:
    (result,) = findings(state(tmp_path, collect(authorizer)))
    assert result.status is Status.PASS


def test_unlisted_authorizer_is_unknown_with_a_gap(tmp_path: Path) -> None:
    collected = collect("SOMETHING_NEW")
    assert gaps(collected)[f"{TOOL}.caller_authentication"] == AUTHORIZER_NOT_STATED
    (result,) = findings(state(tmp_path, collected))
    assert result.status is Status.UNKNOWN


def test_open_gateway_tool_with_no_stated_target_is_unknown() -> None:
    """The collector cannot say what a target does, but an open gateway is still worth naming."""
    (result,) = findings(collect("NONE"))
    assert result.status is Status.UNKNOWN
    assert result.message == (
        "Anyone can call 'crm'; whether it writes to a business system or sends to an outside "
        "recipient is not known."
    )


def test_authenticated_gateway_tool_with_no_stated_target_gives_no_outcome() -> None:
    assert findings(collect("AWS_IAM")) == []


def test_authenticate_only_is_unknown_until_a_manifest_confirms_protection(
    tmp_path: Path,
) -> None:
    collected = collect("AUTHENTICATE_ONLY")
    assert gaps(collected)[f"{TOOL}.caller_authentication"] == AUTHENTICATE_ONLY_REASON
    (result,) = findings(state(tmp_path, collected))
    assert result.status is Status.UNKNOWN
    (confirmed,) = findings(state(tmp_path, collected, caller_authentication=True))
    assert confirmed.status is Status.PASS


def test_sending_tool_fails_the_same_way(tmp_path: Path) -> None:
    snapshot = state(tmp_path, collect("NONE"), writes=[], sends_to=["mail"])
    (result,) = findings(snapshot)
    assert result.status is Status.FAIL
    assert "sends to 'Customer mail'" in result.message


def test_manifest_states_the_value_and_closes_the_gap(tmp_path: Path) -> None:
    snapshot = state(tmp_path, collect("SOMETHING_NEW"), caller_authentication=False)
    assert f"{TOOL}.caller_authentication" not in gaps(snapshot)
    (result,) = findings(snapshot)
    assert result.status is Status.FAIL


def test_manifest_that_disagrees_with_the_collected_value_gives_unknown(tmp_path: Path) -> None:
    snapshot = state(tmp_path, collect("NONE"), caller_authentication=True)
    assert gaps(snapshot)[f"{TOOL}.caller_authentication"] == DISAGREE
    tool = next(n for n in snapshot.nodes if isinstance(n, Tool) and n.id == TOOL)
    assert tool.caller_authentication is None
    (result,) = findings(snapshot)
    assert result.status is Status.UNKNOWN


def test_gateway_answer_with_an_empty_authorizer_type_is_unknown_with_a_gap(tmp_path: Path) -> None:
    collected = collect("")
    assert gaps(collected)[f"{TOOL}.caller_authentication"] == AUTHORIZER_NOT_STATED
    (result,) = findings(state(tmp_path, collected))
    assert result.status is Status.UNKNOWN


@pytest.mark.parametrize("authorizer", ["AUTHENTICATE_ONLY", "SOMETHING_NEW"])
def test_collect_only_tool_with_unknown_callers_is_unknown(authorizer: str) -> None:
    (result,) = findings(collect(authorizer))
    assert result.status is Status.UNKNOWN
    assert result.message == (
        "It is not known who may call 'crm'; whether it writes to a business system or sends to "
        "an outside recipient is not known."
    )
