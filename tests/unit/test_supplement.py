from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from wardscape.collectors.base import CollectionError
from wardscape.collectors.cloudformation import CloudFormationCollector
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.supplement import DISAGREE, supplement
from wardscape.engine import analyze
from wardscape.model.finding import Status
from wardscape.model.nodes import Approval, Provenance, Tool, ToolEffect
from wardscape.model.snapshot import CollectionGap, Snapshot

EXAMPLE = Path(__file__).parents[2] / "examples" / "bedrock-assistant"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)


def snapshot(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]] | None = None,
    gaps: list[str] | None = None,
    source: str = "cloudformation:app.yaml",
    provenance: str = "declared",
) -> Snapshot:
    return Snapshot.model_validate(
        {
            "schema_version": "0.8",
            "collected_at": WHEN,
            "source": source,
            "nodes": [{"provenance": provenance, "name": item["id"], **item} for item in nodes],
            "edges": [{"provenance": provenance, **item} for item in edges or []],
            "gaps": [{"scope": scope, "reason": "not stated"} for scope in gaps or []],
        }
    )


def manifest(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]] | None = None,
    gaps: list[str] | None = None,
) -> Snapshot:
    return snapshot(nodes, edges, gaps, source="example")


TOOL = {"id": "tool/Helper/act", "kind": "tool"}
AGENT = {"id": "agent/Helper", "kind": "agent"}
IDENTITY = {"id": "identity/Runner", "kind": "identity"}


def tool(snapshot: Snapshot) -> Tool:
    node = next(item for item in snapshot.nodes if item.id == TOOL["id"])
    assert isinstance(node, Tool)
    return node


def scopes(snapshot: Snapshot) -> set[str]:
    return {gap.scope for gap in snapshot.gaps}


# The example


def test_example_manifest_closes_every_gap_and_shows_the_path() -> None:
    collected = CloudFormationCollector(EXAMPLE / "template.yaml", WHEN).collect()
    described = ManifestCollector(EXAMPLE / "wardscape.yaml").collect()
    combined = supplement(collected, described)
    assert len(collected.gaps) == 16
    assert combined.gaps == ()
    assert combined.collected_at == WHEN
    assert combined.source == "cloudformation:template.yaml + manifest:credit-assistant"
    paths = {
        finding.path[0].node_id
        for finding in analyze(combined).findings
        if finding.rule_id == "untrusted_input_to_business_write" and finding.status is Status.FAIL
    }
    assert paths == {"input/customer-email", "input/MarketNews"}


# Attributes


@pytest.mark.parametrize(
    ("collected", "described", "expected"),
    [
        ("code_execution", None, ToolEffect.CODE_EXECUTION),
        (None, "write", ToolEffect.WRITE),
        ("write", "write", ToolEffect.WRITE),
        (None, None, None),
    ],
)
def test_a_value_stated_by_one_source_is_kept(
    collected: str | None, described: str | None, expected: ToolEffect | None
) -> None:
    combined = supplement(
        snapshot([{**TOOL, "effect": collected}]), manifest([{**TOOL, "effect": described}])
    )
    assert tool(combined).effect == expected
    assert combined.gaps == ()


def test_different_values_become_unknown_with_a_gap() -> None:
    combined = supplement(
        snapshot([{**TOOL, "effect": "code_execution"}]),
        manifest([{**TOOL, "effect": "irreversible"}]),
    )
    assert tool(combined).effect is None
    assert combined.gaps == (CollectionGap(scope="tool/Helper/act.effect", reason=DISAGREE),)


def test_different_values_of_a_relationship_become_unknown_with_a_gap() -> None:
    edge = {"source": AGENT["id"], "target": TOOL["id"], "kind": "can_invoke"}
    combined = supplement(
        snapshot([AGENT, TOOL], [{**edge, "approval": "some_calls"}]),
        manifest([AGENT, TOOL], [{**edge, "approval": "human"}]),
    )
    assert combined.edges[0].approval is None
    assert scopes(combined) == {"agent/Helper -can_invoke-> tool/Helper/act.approval"}


def test_relationship_attribute_from_one_source_is_kept() -> None:
    edge = {"source": AGENT["id"], "target": TOOL["id"], "kind": "can_invoke"}
    combined = supplement(
        snapshot([AGENT, TOOL], [edge]), manifest([AGENT, TOOL], [{**edge, "approval": "human"}])
    )
    assert combined.edges[0].approval is Approval.HUMAN


def test_collected_name_is_kept() -> None:
    combined = supplement(
        snapshot([{**TOOL, "name": "act"}]), manifest([{**TOOL, "name": "Act on contracts"}])
    )
    assert tool(combined).name == "act"


def test_observed_provenance_wins() -> None:
    combined = supplement(snapshot([TOOL], provenance="observed"), manifest([TOOL]))
    assert tool(combined).provenance is Provenance.OBSERVED


def test_one_id_with_two_kinds_is_an_error() -> None:
    with pytest.raises(CollectionError, match="is a tool in the collected configuration"):
        supplement(snapshot([TOOL]), manifest([{"id": TOOL["id"], "kind": "agent"}]))


def test_manifest_that_matches_nothing_gives_the_union() -> None:
    collected = snapshot([TOOL], gaps=["tool/Helper/act.writes"])
    described = manifest([AGENT], gaps=["agent/Helper.users"])
    combined = supplement(collected, described)
    assert {node.id for node in combined.nodes} == {TOOL["id"], AGENT["id"]}
    assert scopes(combined) == {"tool/Helper/act.writes", "agent/Helper.users"}


# Gaps


def test_manifest_closes_a_gap_of_a_field_it_states() -> None:
    collected = snapshot([TOOL], gaps=["tool/Helper/act.writes", "tool/Helper/act.reads"])
    described = manifest([TOOL], gaps=["tool/Helper/act.reads"])
    assert scopes(supplement(collected, described)) == {"tool/Helper/act.reads"}


def test_collector_closes_a_gap_of_a_field_it_states() -> None:
    collected = snapshot([AGENT], gaps=["agent/Helper.users"])
    described = manifest([AGENT], gaps=["agent/Helper.users", "agent/Helper.tools"])
    assert scopes(supplement(collected, described)) == {"agent/Helper.users"}


def test_gap_of_a_field_that_a_manifest_cannot_state_is_kept() -> None:
    collected = snapshot([AGENT], gaps=["agent/Helper.collaborators", "template"])
    assert scopes(supplement(collected, manifest([AGENT]))) == {
        "agent/Helper.collaborators",
        "template",
    }


def test_tool_identity_closes_only_when_the_manifest_names_one() -> None:
    collected = snapshot([TOOL], gaps=["tool/Helper/act.identity"])
    unnamed = supplement(collected, manifest([TOOL]))
    assert scopes(unnamed) == {"tool/Helper/act.identity"}
    runs_as = {"source": TOOL["id"], "target": IDENTITY["id"], "kind": "runs_as"}
    named = supplement(collected, manifest([TOOL, IDENTITY], [runs_as]))
    assert scopes(named) == set()


@pytest.mark.parametrize("field", ["origin", "effect"])
def test_attribute_gap_closes_only_when_the_manifest_states_a_value(field: str) -> None:
    collected = snapshot([TOOL], gaps=[f"tool/Helper/act.{field}"])
    assert scopes(supplement(collected, manifest([TOOL]))) == {f"tool/Helper/act.{field}"}
    value = {"origin": "third_party", "effect": "read"}[field]
    combined = supplement(collected, manifest([{**TOOL, field: value}]))
    assert scopes(combined) == set()
    assert getattr(tool(combined), field) == value


def test_different_origins_become_unknown_with_a_gap() -> None:
    combined = supplement(
        snapshot([{**TOOL, "origin": "application"}]),
        manifest([{**TOOL, "origin": "third_party"}]),
    )
    assert tool(combined).origin is None
    assert combined.gaps == (CollectionGap(scope="tool/Helper/act.origin", reason=DISAGREE),)


# Account snapshots with regions

BEDROCK = "bedrock:eu-central-1,us-east-1"


def regional(source: str = BEDROCK) -> Snapshot:
    return snapshot(
        [
            {"id": "agent/eu-central-1/Helper", "kind": "agent"},
            {"id": "agent/us-east-1/Helper", "kind": "agent"},
        ],
        gaps=["agent/eu-central-1/Helper.users"],
        source=source,
        provenance="observed",
    )


def test_manifest_with_the_region_in_its_key_matches_one_region() -> None:
    qualified = "tool/eu-central-1/Helper/act"
    collected = snapshot(
        [{"id": qualified, "kind": "tool"}],
        gaps=[f"{qualified}.effect"],
        source=BEDROCK,
        provenance="observed",
    )
    described = manifest([{"id": qualified, "kind": "tool", "effect": "read"}])
    combined = supplement(collected, described)
    assert [node.id for node in combined.nodes] == [qualified]
    assert isinstance(combined.nodes[0], Tool) and combined.nodes[0].effect is ToolEffect.READ
    assert f"{qualified}.effect" not in scopes(combined)


def test_manifest_key_without_the_region_names_the_qualified_ids() -> None:
    with pytest.raises(CollectionError) as error:
        supplement(regional(), manifest([AGENT]))
    assert str(error.value) == (
        "agent/Helper: the collected ids carry a region; "
        "write eu-central-1/Helper or us-east-1/Helper as the key"
    )


def test_tool_key_without_the_region_is_rejected() -> None:
    collected = snapshot(
        [{"id": "tool/eu-central-1/Helper/act", "kind": "tool"}],
        source="bedrock:eu-central-1",
        provenance="observed",
    )
    with pytest.raises(CollectionError, match="write eu-central-1/Helper/act as the key"):
        supplement(collected, manifest([TOOL]))


def test_manifest_tool_named_like_a_collected_one_in_a_suffix_stays_declared() -> None:
    collected = snapshot(
        [{"id": "tool/eu-central-1/Helper/act", "kind": "tool"}],
        source="bedrock:eu-central-1",
        provenance="observed",
    )
    own = {"id": "tool/act", "kind": "tool"}
    combined = supplement(collected, manifest([own]))
    assert {node.id for node in combined.nodes} == {"tool/eu-central-1/Helper/act", "tool/act"}


def test_manifest_entry_matching_no_region_stays_declared() -> None:
    other = {"id": "agent/OnlyInCode", "kind": "agent"}
    combined = supplement(regional(), manifest([other]))
    assert "agent/OnlyInCode" in {node.id for node in combined.nodes}


def test_snapshot_from_another_collector_is_not_checked_for_regions() -> None:
    collected = snapshot([{"id": "agent/eu/Helper", "kind": "agent"}])
    combined = supplement(collected, manifest([AGENT]))
    assert {node.id for node in combined.nodes} == {"agent/eu/Helper", "agent/Helper"}


# Tools whose callers a collector cannot see


def test_a_manifest_agent_that_invokes_a_tool_closes_its_callers_gap() -> None:
    # Intent: docs/specs/agentcore-collector.md item 6. AWS does not record who calls a gateway.
    invoke = {"source": AGENT["id"], "target": TOOL["id"], "kind": "can_invoke"}
    collected = snapshot([TOOL], gaps=["tool/Helper/act.callers"])
    linked = supplement(collected, manifest([AGENT, TOOL], [invoke]))
    assert "tool/Helper/act.callers" not in scopes(linked)
    unlinked = supplement(collected, manifest([AGENT, TOOL]))
    assert "tool/Helper/act.callers" in scopes(unlinked)


def test_a_manifest_agent_does_not_close_the_gap_of_a_runtime_in_a_template(
    tmp_path: Path,
) -> None:
    template = tmp_path / "app.yaml"
    template.write_text("Resources:\n  Support: {Type: AWS::BedrockAgentCore::Runtime}\n")
    collected = CloudFormationCollector(template, WHEN).collect()
    combined = supplement(collected, manifest([{"id": "agent/Support", "kind": "agent"}]))
    assert "agent/Support" in scopes(combined)
