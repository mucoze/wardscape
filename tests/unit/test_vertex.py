"""The Vertex AI collector, against responses written from Google's public v1 discovery documents.

Intent: step F of docs/specs/mcp-delegation-memory.md, specified in docs/specs/vertex-collector.md;
sections 10 to 13 of that specification close the gaps that were open for it, and sections 14 and
15 (VPC Service Controls and the audit configuration above the project) close the rest, as asked
by the plan of the 0.4.0 beta. No test calls Google Cloud. The fixtures in tests/unit/vertex use
the field names of <api>.googleapis.com/$discovery/rest?version=v1 for aiplatform, modelarmor,
agentregistry, cloudasset, iam and accesscontextmanager; the floor settings are the request
bodies of Google's Model Armor guides, and
the role files hold the permissions that Google's IAM reference lists for those roles. disabled.json
is the JSON error of AIP-193 with the SERVICE_DISABLED ErrorInfo of google/api/error_reason.proto,
the status and reason that Google gives for an API that is turned off. CANARY-9c2d
marks every field that the collector must drop.
"""

import builtins
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from wardscape.cli import app
from wardscape.collectors.base import CollectionError
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.supplement import supplement
from wardscape.collectors.vertex import (
    ANCESTOR_POLICY_MISSING,
    ANCESTORS_ODD,
    AUDIT_EXEMPTS,
    AUDIT_ODD,
    BANKS_UNLISTED,
    CONDITIONAL,
    DEDICATED_ENDPOINT,
    ENDPOINT_ODD,
    ENDPOINT_POLICIES,
    FLOOR_BLOCKS_ENGINE,
    FLOOR_BLOCKS_GEMINI_ONLY,
    FLOOR_FILTER_UNSET,
    FLOOR_ODD,
    FLOOR_OFF_ENGINE,
    INHERITED,
    INSTALL_HINT,
    MAY_INCLUDE,
    NO_POLICY,
    NO_THREAT_DETECTION,
    NO_TOOLS,
    ODD_ROLE,
    OTHER_LOGS,
    OVER_LIMIT,
    PERIMETER_BRIDGE,
    PERIMETER_DRY_RUN,
    PERIMETER_INGRESS,
    PERIMETER_LEVEL,
    PERIMETER_LIMIT,
    PERIMETER_MANY,
    PERIMETER_ODD,
    PRIVATE_AUDIT,
    ROLE_LIMIT,
    TOOL_NOT_READ,
    UNCLASSIFIED,
    ApiError,
    VertexCollector,
    _GoogleTransport,  # pyright: ignore[reportPrivateUsage]
)
from wardscape.engine import analyze
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    AgentMemory,
    Identity,
    McpServer,
    McpTransport,
    ModelDeployment,
    NetworkExposure,
    Provenance,
    Tool,
    ToolEffect,
)
from wardscape.model.snapshot import Snapshot

FIXTURES = Path(__file__).parent / "vertex"
ACM = "accesscontextmanager.googleapis.com"
POLICY = "accessPolicies/9988776655"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)
PROJECT = "fleet-demo-123456"
LOCATION = "europe-west4"
PARENT = f"projects/{PROJECT}/locations/{LOCATION}"
HOST = f"{LOCATION}-aiplatform.googleapis.com"
CANARY = "CANARY-9c2d"
SUPPORT = "identity/support-agent-fleet-demo-123456-iam-gserviceaccount-com"
SERVICE_AGENT = "identity/service-123456789012-gcp-sa-aiplatform-re-iam-gserviceaccount-com"
ISOLATED = f"identity/{PROJECT}-{LOCATION}-3333333333333333333"
SERVING = "identity/serving-fleet-demo-123456-iam-gserviceaccount-com"
CLASSIFIER = f"model/{PROJECT}/{LOCATION}/5555555555/7777777777"
FALLBACK = f"model/{PROJECT}/{LOCATION}/6666666666/9999999999"
FORECASTER = f"model/{PROJECT}/{LOCATION}/1212121212"
TICKET_TOOLS = f"{PROJECT}/{LOCATION}/agentregistry-5d1c2a8e-0b7f-4c1e-9a43-2f6d8b1c7e01"
CRM_BRIDGE = f"{PROJECT}/{LOCATION}/agentregistry-8f3e6b21-4d5a-4b6c-8e9f-0a1b2c3d4e5f"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / f"{name}.json").read_text())


class Recorded:
    """Answers `GET` requests with recorded bodies and remembers every request."""

    def __init__(self, answers: Mapping[str, Any]) -> None:
        # Keyed by "<kind>" or "<kind>?<pageToken>"; an ApiError value is raised.
        self.answers = answers
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        self.requests.append((host, path, dict(params)))
        kind = path.rsplit("/", 1)[-1]
        if path.endswith(":batchGetAssetsHistory"):
            kind = "history:" + params["assetNames"].removeprefix(
                "//cloudresourcemanager.googleapis.com/"
            )
        token = params.get("pageToken")
        answer = self.answers[f"{kind}?{token}" if token else kind]
        if isinstance(answer, Exception):
            raise answer
        return answer


def healthy() -> dict[str, Any]:
    return {
        "models": fixture("models"),
        "reasoningEngines": fixture("reasoningEngines-1"),
        "reasoningEngines?page-2": fixture("reasoningEngines-2"),
        "endpoints": fixture("endpoints"),
        "mcpServers": fixture("mcpServers"),
        "floorSetting": fixture("floorSetting"),
        "assets": fixture("assets"),
        "accessPolicies": fixture("accessPolicies"),
        "servicePerimeters": fixture("servicePerimeters"),
        "accessLevels": fixture("accessLevels"),
        "history:organizations/1234": fixture("history-organizations"),
        "history:folders/5678": fixture("history-folders"),
        "aiplatform.user": fixture("aiplatform.user"),
        "aiplatform.reasoningEngineServiceAgent": fixture("aiplatform.reasoningEngineServiceAgent"),
        "aiplatform.viewer": fixture("aiplatform.viewer"),
        "servingReader": fixture("servingReader"),
    }


def collect(answers: Mapping[str, Any] | None = None) -> tuple[Snapshot, Recorded]:
    transport = Recorded(answers or healthy())
    snapshot = VertexCollector(PROJECT, [LOCATION], transport, WHEN).collect()
    return snapshot, transport


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in snapshot.edges if edge.kind is kind}


def gap_scopes(snapshot: Snapshot) -> set[str]:
    return {gap.scope for gap in snapshot.gaps}


def gap_reason(snapshot: Snapshot, scope: str) -> str | None:
    return next((gap.reason for gap in snapshot.gaps if gap.scope == scope), None)


def roles(snapshot: Snapshot) -> dict[tuple[str, str], AccessLevel | None]:
    return {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }


def with_policy(**changes: Any) -> dict[str, Any]:
    """The healthy answers with the project asset of the allow policy changed."""
    assets = fixture("assets")
    assets["assets"][0].update(changes)
    return {**healthy(), "assets": assets}


def test_engines_become_agents_that_run_as_their_identity() -> None:
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    support = f"agent/{PROJECT}/{LOCATION}/1111111111111111111"
    research = f"agent/{PROJECT}/{LOCATION}/2222222222222222222"
    isolated = f"agent/{PROJECT}/{LOCATION}/3333333333333333333"
    nameless = f"agent/{PROJECT}/{LOCATION}/4444444444444444444"

    assert isinstance(nodes[support], Agent) and nodes[support].name == "Support Agent"
    assert {node.id for node in snapshot.nodes if isinstance(node, Agent)} == {
        support,
        research,
        isolated,
        nameless,
    }
    assert edges(snapshot, EdgeKind.CONTAINS) == {
        (f"app/{PROJECT}", agent) for agent in (support, research, isolated, nameless)
    }
    assert edges(snapshot, EdgeKind.RUNS_AS) == {
        (support, SUPPORT),
        (research, SERVICE_AGENT),
        (isolated, ISOLATED),
    }
    identity = nodes[SUPPORT]
    assert isinstance(identity, Identity)
    assert identity.name == "support-agent@fleet-demo-123456.iam.gserviceaccount.com"
    assert f"{nameless}.identity" in gap_scopes(snapshot)


def test_what_the_code_decides_is_a_gap_never_an_empty_list() -> None:
    snapshot, _ = collect()
    agent = f"agent/{PROJECT}/{LOCATION}/1111111111111111111"
    scopes = gap_scopes(snapshot)
    for field in ("users", "inputs", "tools", "knowledge", "guardrail", "delegates_to", "models"):
        assert f"{agent}.{field}" in scopes
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == set()
    assert edges(snapshot, EdgeKind.DELEGATES_TO) == set()


def test_memory_bank_becomes_memory_with_its_retention() -> None:
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    support = f"{PROJECT}/{LOCATION}/1111111111111111111"
    research = f"{PROJECT}/{LOCATION}/2222222222222222222"

    limited = nodes[f"memory/{support}"]
    unlimited = nodes[f"memory/{research}"]
    assert isinstance(limited, AgentMemory) and isinstance(unlimited, AgentMemory)
    assert limited.retention_limited is True
    assert unlimited.retention_limited is False
    for memory in (limited, unlimited):
        assert (memory.scope, memory.tenant_isolation, memory.per_user_authorization) == (
            None,
            None,
            None,
        )
    assert (
        edges(snapshot, EdgeKind.READS_MEMORY)
        == edges(snapshot, EdgeKind.WRITES_MEMORY)
        == {
            (f"agent/{support}", f"memory/{support}"),
            (f"agent/{research}", f"memory/{research}"),
        }
    )
    assert {f"agent/{support}.reads_memory", f"agent/{support}.writes_memory"} <= gap_scopes(
        snapshot
    )
    assert not any(node.id.startswith("memory/") and "3333" in node.id for node in snapshot.nodes)


def test_a_manifest_closes_the_delegation_and_memory_gaps_of_an_engine(tmp_path: Path) -> None:
    # The path rules and a manifest read the gaps delegates_to, reads_memory and writes_memory of
    # an agent (src/wardscape/graph/paths.py, docs/specs/mcp-delegation-memory.md), so a manifest
    # that states them must close the gaps the collector reports under those names.
    support = f"{PROJECT}/{LOCATION}/1111111111111111111"
    research = f"{PROJECT}/{LOCATION}/2222222222222222222"
    manifest = tmp_path / "wardscape.yaml"
    manifest.write_text(
        "version: 1\n"
        "last_reviewed: 2026-12-24\n"
        "name: fleet-demo-vertex\n"
        "agents:\n"
        f"  {support}:\n"
        f"    delegates_to: [{research}]\n"
        f"    reads_memory: [{support}]\n"
        f"    writes_memory: [{support}]\n"
        f"  {research}: {{}}\n"
        "agent_memory:\n"
        f"  {support}: {{name: Support Agent memory bank}}\n"
    )
    collected, _ = collect()
    combined = supplement(collected, ManifestCollector(manifest).collect())
    scopes = gap_scopes(combined)
    for field in ("delegates_to", "reads_memory", "writes_memory"):
        assert f"agent/{support}.{field}" in gap_scopes(collected)
        assert f"agent/{support}.{field}" not in scopes
    assert (f"agent/{support}", f"agent/{research}") in edges(combined, EdgeKind.DELEGATES_TO)
    assert f"agent/{support}" in analyze(collected).memory_unjudged_agents
    assert f"agent/{support}" not in analyze(combined).memory_unjudged_agents


def test_deployed_models_are_named_by_their_model_and_use_iam() -> None:
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    named = nodes[f"model/{PROJECT}/{LOCATION}/5555555555/7777777777"]
    fallback = nodes[f"model/{PROJECT}/{LOCATION}/6666666666/9999999999"]

    assert isinstance(named, ModelDeployment) and isinstance(fallback, ModelDeployment)
    assert named.name == "ticket-classifier"
    assert fallback.name == "fallback-name"
    assert named.key_access_enabled is False
    assert SERVING in nodes
    # No agent is known to call an endpoint, so only the engines' placeholders are used.
    used = {target for _, target in edges(snapshot, EdgeKind.USES_MODEL)}
    assert named.id not in used and fallback.id not in used


def test_only_the_get_requests_of_the_specification_are_made_and_pages_are_followed() -> None:
    _, transport = collect()
    assert [(host, path) for host, path, _ in transport.requests] == [
        (HOST, f"{PARENT}/models"),
        (HOST, f"{PARENT}/reasoningEngines"),
        (HOST, f"{PARENT}/reasoningEngines"),
        (HOST, f"{PARENT}/endpoints"),
        ("agentregistry.googleapis.com", f"{PARENT}/mcpServers"),
        ("modelarmor.googleapis.com", f"projects/{PROJECT}/locations/global/floorSetting"),
        ("cloudasset.googleapis.com", f"projects/{PROJECT}/assets"),
        ("iam.googleapis.com", "roles/aiplatform.user"),
        ("iam.googleapis.com", "roles/aiplatform.reasoningEngineServiceAgent"),
        ("iam.googleapis.com", "roles/aiplatform.viewer"),
        ("iam.googleapis.com", f"projects/{PROJECT}/roles/servingReader"),
        ("cloudasset.googleapis.com", "organizations/1234:batchGetAssetsHistory"),
        (ACM, "accessPolicies"),
        (ACM, f"{POLICY}/servicePerimeters"),
        (ACM, f"{POLICY}/accessLevels"),
    ]
    assert transport.requests[2][2]["pageToken"] == "page-2"
    assert transport.requests[6][2]["contentType"] == "IAM_POLICY"
    assert transport.requests[6][2]["assetTypes"] == "cloudresourcemanager.googleapis.com/Project"


def test_global_location_uses_the_global_host() -> None:
    transport = Recorded(healthy())
    VertexCollector(PROJECT, ["global"], transport, WHEN).collect()
    hosts = {
        host for host, _, _ in transport.requests if host.endswith("aiplatform.googleapis.com")
    }
    assert hosts == {"aiplatform.googleapis.com"}


def test_dropped_fields_never_reach_the_snapshot() -> None:
    snapshot, _ = collect()
    assert CANARY not in snapshot.model_dump_json()


def test_a_denied_call_is_a_gap_naming_the_operation_and_the_status() -> None:
    answers = {**healthy(), "endpoints": ApiError(403, "PERMISSION_DENIED")}
    snapshot, _ = collect(answers)
    gap = next(gap for gap in snapshot.gaps if gap.scope.endswith("/endpoints"))
    assert gap.scope == f"vertex/{PROJECT}/{LOCATION}/endpoints"
    assert gap.reason == "endpoints.list failed: 403 PERMISSION_DENIED"
    assert not any(node.id.startswith(f"model/{PROJECT}/{LOCATION}/5") for node in snapshot.nodes)
    assert any(isinstance(node, Agent) for node in snapshot.nodes)


def test_credentials_that_are_refused_stop_the_run() -> None:
    answers = {**healthy(), "models": ApiError(401, "UNAUTHENTICATED")}
    with pytest.raises(CollectionError, match="credentials were refused"):
        collect(answers)


def test_a_location_where_nothing_can_be_read_stops_the_run() -> None:
    denied = ApiError(403, "PERMISSION_DENIED")
    with pytest.raises(CollectionError, match="no resource kind"):
        collect(
            {
                "models": denied,
                "reasoningEngines": denied,
                "endpoints": denied,
                "mcpServers": denied,
            }
        )


def test_one_unreadable_location_is_a_gap_while_another_is_read() -> None:
    class Split(Recorded):
        def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
            if host.startswith("us-central1"):
                raise ApiError(404, "NOT_FOUND")
            return super().get(host, path, params)

    transport = Split(healthy())
    snapshot = VertexCollector(PROJECT, [LOCATION, "us-central1"], transport, WHEN).collect()
    assert f"vertex/{PROJECT}/us-central1/reasoningEngines" in gap_scopes(snapshot)
    assert any(isinstance(node, Agent) for node in snapshot.nodes)


def floor_that_blocks(**changes: Any) -> dict[str, Any]:
    """The floor setting of Google's configuration guide, which blocks, with fields changed."""
    return {**fixture("floorSetting-block"), **changes}


def floor_with_injection_filter(enforcement: str | None) -> dict[str, Any]:
    body = floor_that_blocks()
    settings = body["filterConfig"]
    if enforcement is None:
        del settings["piAndJailbreakFilterSettings"]
    else:
        settings["piAndJailbreakFilterSettings"]["filterEnforcement"] = enforcement
    return body


def test_a_floor_setting_that_only_inspects_leaves_deployed_models_without_a_filter() -> None:
    # Specification, section 10: inspectOnly with no inspectAndBlock does not block.
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    for model_id in (CLASSIFIER, FALLBACK):
        model = nodes[model_id]
        assert isinstance(model, ModelDeployment)
        assert model.prompt_attack_filter is False
        assert f"{model_id}.prompt_attack_filter" not in gap_scopes(snapshot)
    engine_model = f"model/{PROJECT}/{LOCATION}/1111111111111111111"
    assert gap_reason(snapshot, f"{engine_model}.prompt_attack_filter") == FLOOR_OFF_ENGINE


def test_a_floor_setting_that_blocks_leaves_deployed_models_unknown_with_a_gap() -> None:
    # Specification, section 10: the floor setting screens only Gemini calls.
    snapshot, _ = collect({**healthy(), "floorSetting": floor_that_blocks()})
    model = next(node for node in snapshot.nodes if node.id == CLASSIFIER)
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is None
    assert gap_reason(snapshot, f"{CLASSIFIER}.prompt_attack_filter") == FLOOR_BLOCKS_GEMINI_ONLY
    engine_model = f"model/{PROJECT}/{LOCATION}/1111111111111111111"
    assert gap_reason(snapshot, f"{engine_model}.prompt_attack_filter") == FLOOR_BLOCKS_ENGINE


@pytest.mark.parametrize(
    ("floor", "expected", "reason"),
    [
        pytest.param(floor_that_blocks(enableFloorSettingEnforcement=False), False, None, id="off"),
        pytest.param(
            floor_that_blocks(integratedServices=["GOOGLE_MCP_SERVER"]),
            False,
            None,
            id="not-integrated",
        ),
        pytest.param(floor_with_injection_filter("DISABLED"), False, None, id="filter-disabled"),
        pytest.param(
            floor_with_injection_filter(None), None, FLOOR_FILTER_UNSET, id="filter-unset"
        ),
        pytest.param(
            floor_that_blocks(enableFloorSettingEnforcement="true"), None, FLOOR_ODD, id="odd"
        ),
        pytest.param(
            ApiError(403, "PERMISSION_DENIED"),
            None,
            "getFloorSetting failed: 403 PERMISSION_DENIED",
            id="denied",
        ),
    ],
)
def test_each_floor_setting_state_decides_the_filter_of_deployed_models(
    floor: Any, expected: bool | None, reason: str | None
) -> None:
    # Specification, section 10, the table of states.
    snapshot, _ = collect({**healthy(), "floorSetting": floor})
    model = next(node for node in snapshot.nodes if node.id == CLASSIFIER)
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is expected
    assert gap_reason(snapshot, f"{CLASSIFIER}.prompt_attack_filter") == reason
    engine_model = f"model/{PROJECT}/{LOCATION}/1111111111111111111"
    assert gap_reason(snapshot, f"{engine_model}.prompt_attack_filter") == (
        reason or FLOOR_OFF_ENGINE
    )


def test_registry_mcp_servers_provide_declared_tools_whose_effect_follows_the_hints() -> None:
    # Specification, section 11.
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    server = nodes[f"mcp/{TICKET_TOOLS}"]
    assert isinstance(server, McpServer)
    assert server.name == "ticket-tools"
    assert server.provenance is Provenance.DECLARED
    assert server.transport is McpTransport.REMOTE
    assert (server.origin, server.version_pinned, server.caller_authentication) == (
        None,
        None,
        None,
    )
    effects = {
        node.name: node.effect
        for node in snapshot.nodes
        if isinstance(node, Tool) and node.id.startswith(f"tool/{TICKET_TOOLS}/")
    }
    assert effects == {
        "search_tickets": ToolEffect.READ,
        "add_comment": ToolEffect.WRITE,
        "close_ticket": ToolEffect.IRREVERSIBLE,
        "export_tickets": None,
    }
    tool = f"tool/{TICKET_TOOLS}/close_ticket"
    assert nodes[tool].provenance is Provenance.DECLARED
    assert (f"mcp/{TICKET_TOOLS}", tool) in edges(snapshot, EdgeKind.PROVIDES)
    assert gap_reason(snapshot, f"mcp/{TICKET_TOOLS}.tool_effects") == TOOL_NOT_READ
    assert not any(scope.startswith("tool/") for scope in gap_scopes(snapshot))
    assert gap_reason(snapshot, f"mcp/{CRM_BRIDGE}.provides") == NO_TOOLS
    assert not any(target.startswith("mcp/") for _, target in edges(snapshot, EdgeKind.CAN_INVOKE))


def test_two_tools_of_one_name_are_both_kept() -> None:
    # Specification, section 11: a second tool of the same name must not hide the first.
    servers = fixture("mcpServers")
    tools = servers["mcpServers"][0]["tools"]
    tools.append({**tools[2], "name": "search_tickets"})
    snapshot, _ = collect({**healthy(), "mcpServers": servers})
    effects = {node.id: node.effect for node in snapshot.nodes if isinstance(node, Tool)}
    assert effects[f"tool/{TICKET_TOOLS}/search_tickets"] is ToolEffect.READ
    assert effects[f"tool/{TICKET_TOOLS}/search_tickets-2"] is ToolEffect.IRREVERSIBLE


class Refusal:
    """The signed session, refusing every request with one recorded body; it is its own response."""

    status_code = 403

    def __init__(self, body: Any) -> None:
        self.body = body

    def get(self, url: str, params: Mapping[str, str], timeout: int) -> Any:
        return self

    def json(self) -> Any:
        return self.body


def signed(session: Any) -> _GoogleTransport:
    transport = _GoogleTransport.__new__(_GoogleTransport)
    transport._session = session  # pyright: ignore[reportPrivateUsage]
    return transport


class TurnedOff(Recorded):
    """Recorded answers, except that Agent Registry and Model Armor answer through the transport
    that signs requests, with Google's answer for an API that is turned off in the project."""

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        if host in {"agentregistry.googleapis.com", "modelarmor.googleapis.com"}:
            return signed(Refusal(fixture("disabled"))).get(host, path, params)
        return super().get(host, path, params)


def test_an_api_that_is_turned_off_is_a_gap_naming_service_disabled_never_a_pass() -> None:
    # Specification, section 8: Agent Registry and Model Armor are their own APIs and may be off.
    # Google then answers 403 PERMISSION_DENIED, as for a missing permission, and only the reason
    # SERVICE_DISABLED of its ErrorInfo tells them apart.
    snapshot = VertexCollector(PROJECT, [LOCATION], TurnedOff(healthy()), WHEN).collect()
    assert gap_reason(snapshot, f"vertex/{PROJECT}/{LOCATION}/mcpServers") == (
        "mcpServers.list failed: 403 PERMISSION_DENIED (SERVICE_DISABLED)"
    )
    assert gap_reason(snapshot, f"{CLASSIFIER}.prompt_attack_filter") == (
        "getFloorSetting failed: 403 PERMISSION_DENIED (SERVICE_DISABLED)"
    )
    assert not any(isinstance(node, McpServer) for node in snapshot.nodes)
    assert any(isinstance(node, Agent) for node in snapshot.nodes)
    classifier = next(node for node in snapshot.nodes if node.id == CLASSIFIER)
    assert isinstance(classifier, ModelDeployment) and classifier.prompt_attack_filter is None
    filters = {
        finding.status
        for finding in analyze(snapshot).findings
        if finding.rule_id == "model_without_prompt_attack_filter"
    }
    assert filters == {Status.UNKNOWN}
    assert CANARY not in snapshot.model_dump_json()


def test_a_reason_of_another_shape_is_dropped() -> None:
    # AGENTS.md: error messages must not repeat input values. AIP-193 allows a reason only in
    # UPPER_SNAKE_CASE, so a reason that holds a resource name is not Google's and is not kept.
    body = fixture("disabled")
    body["error"]["details"][0]["reason"] = f"projects/{CANARY}"
    with pytest.raises(ApiError) as refused:
        signed(Refusal(body)).get(
            "modelarmor.googleapis.com", f"projects/{PROJECT}/locations/global/floorSetting", {}
        )
    assert str(refused.value) == "403 PERMISSION_DENIED"


def test_project_grants_give_each_identity_its_level_on_every_model() -> None:
    # Specification, section 12. The levels follow the permissions that Google's IAM reference
    # lists: Vertex AI User updates and deletes endpoints and models, the Reasoning Engine Service
    # Agent deploys to endpoints, Vertex AI Viewer and the custom role only get and predict.
    snapshot, _ = collect()
    write, read = AccessLevel.WRITE, AccessLevel.READ
    assert roles(snapshot) == {
        (SUPPORT, CLASSIFIER): write,
        (SUPPORT, FALLBACK): write,
        (SUPPORT, FORECASTER): write,
        (SERVICE_AGENT, CLASSIFIER): write,
        (SERVICE_AGENT, FALLBACK): write,
        (ISOLATED, CLASSIFIER): read,
        (ISOLATED, FALLBACK): read,
        (ISOLATED, FORECASTER): read,
        (SERVING, CLASSIFIER): read,
        (SERVING, FALLBACK): read,
    }
    assert not any(
        target.startswith(f"model/{PROJECT}/{LOCATION}/1111") for _, target in roles(snapshot)
    )
    for identity in (SUPPORT, SERVICE_AGENT, ISOLATED):
        assert gap_reason(snapshot, f"{identity}.roles") == f"{INHERITED}; {ENDPOINT_POLICIES}"
    assert gap_reason(snapshot, f"{SERVING}.roles") == (
        f"{CONDITIONAL}; {INHERITED}; {ENDPOINT_POLICIES}"
    )


def test_grants_of_a_project_without_folder_organization_or_endpoint_are_complete() -> None:
    # Specification, section 12: an ancestor above the project and an endpoint can each hold an
    # allow policy that is not read; without both, the project's own policy is the whole of it.
    answers = with_policy(ancestors=["projects/123456789012"])
    snapshot, _ = collect(answers)
    assert gap_reason(snapshot, f"{SUPPORT}.roles") == ENDPOINT_POLICIES
    snapshot, _ = collect({**answers, "endpoints": {}})
    assert roles(snapshot)[(SUPPORT, FORECASTER)] is AccessLevel.WRITE
    assert f"{SUPPORT}.roles" not in gap_scopes(snapshot)
    assert gap_reason(snapshot, f"{SERVING}.roles") is None


def with_bindings(*bindings: dict[str, Any]) -> dict[str, Any]:
    """The healthy answers with bindings added to the allow policy of the project."""
    answers = with_policy()
    answers["assets"]["assets"][0]["iamPolicy"]["bindings"].extend(bindings)
    return answers


def test_a_grant_to_a_group_may_include_every_identity() -> None:
    # Specification, section 12: group members are not read.
    group = {"role": "roles/aiplatform.admin", "members": ["group:ml-platform@example.com"]}
    snapshot, transport = collect(with_bindings(group))
    for identity in (SUPPORT, SERVICE_AGENT, ISOLATED, SERVING):
        reason = gap_reason(snapshot, f"{identity}.roles")
        assert reason is not None and MAY_INCLUDE in reason.split("; ")
    assert ("iam.googleapis.com", "roles/aiplatform.admin") not in {
        (host, path) for host, path, _ in transport.requests
    }


def test_a_grant_to_all_users_applies_to_every_identity() -> None:
    # Specification, section 12: allUsers and allAuthenticatedUsers include every identity.
    public = {"role": "roles/aiplatform.viewer", "members": ["allAuthenticatedUsers"]}
    snapshot, _ = collect(with_bindings(public))
    assert roles(snapshot)[(SERVING, FORECASTER)] is AccessLevel.READ
    assert roles(snapshot)[(SUPPORT, FORECASTER)] is AccessLevel.WRITE


@pytest.mark.parametrize(
    ("permissions", "endpoints", "models", "reason"),
    [
        pytest.param(
            ["aiplatform.endpoints.get", "aiplatform.endpoints.setIamPolicy"],
            AccessLevel.ADMIN,
            None,
            None,
            id="endpoint-policy",
        ),
        pytest.param(
            ["resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy"],
            AccessLevel.ADMIN,
            AccessLevel.ADMIN,
            None,
            id="project-policy",
        ),
        pytest.param(
            ["aiplatform.endpoints.get", "aiplatform.endpoints.deploy"],
            AccessLevel.WRITE,
            None,
            None,
            id="endpoint-deploy",
        ),
        pytest.param(
            ["aiplatform.models.get", "aiplatform.models.delete"],
            None,
            AccessLevel.WRITE,
            None,
            id="model-delete",
        ),
        pytest.param(
            ["aiplatform.models.list", "aiplatform.models.upload"],
            None,
            AccessLevel.WRITE,
            None,
            id="model-upload",
        ),
        pytest.param(
            ["aiplatform.endpoints.create", "aiplatform.endpoints.setPublisherModelConfig"],
            None,
            None,
            None,
            id="no-existing-model",
        ),
        # A method of the v1 discovery document that the IAM reference has no permission for, as a
        # permission that Google adds after this table would look.
        pytest.param(
            ["aiplatform.endpoints.predict", "aiplatform.endpoints.streamGenerateContent"],
            AccessLevel.READ,
            None,
            UNCLASSIFIED,
            id="unclassified",
        ),
    ],
)
def test_the_permissions_of_a_role_give_the_level_of_the_specification(
    permissions: list[str],
    endpoints: AccessLevel | None,
    models: AccessLevel | None,
    reason: str | None,
) -> None:
    # Specification, section 12, the table of permissions, through the custom role of the policy.
    role = {**fixture("servingReader"), "includedPermissions": permissions}
    snapshot, _ = collect({**healthy(), "servingReader": role})
    granted = roles(snapshot)
    assert granted.get((SERVING, CLASSIFIER)) is endpoints
    assert granted.get((SERVING, FORECASTER)) is models
    found = gap_reason(snapshot, f"{SERVING}.roles")
    assert found is not None
    assert (UNCLASSIFIED in found.split("; ")) is (reason == UNCLASSIFIED)


@pytest.mark.parametrize(
    ("role", "identity", "error", "reason"),
    [
        pytest.param(
            "aiplatform.user",
            SUPPORT,
            ApiError(403, "PERMISSION_DENIED"),
            "roles.get failed: 403 PERMISSION_DENIED",
            id="predefined",
        ),
        pytest.param(
            "servingReader",
            SERVING,
            ApiError(404, "NOT_FOUND"),
            "projects.roles.get failed: 404 NOT_FOUND",
            id="custom",
        ),
    ],
)
def test_a_role_that_cannot_be_read_gives_a_gap_and_no_level(
    role: str, identity: str, error: ApiError, reason: str
) -> None:
    # Specification, section 12.
    snapshot, _ = collect({**healthy(), role: error})
    assert not any(source == identity for source, _ in roles(snapshot))
    found = gap_reason(snapshot, f"{identity}.roles")
    assert found is not None and reason in found.split("; ")
    assert (ISOLATED, CLASSIFIER) in roles(snapshot)


@pytest.mark.parametrize(
    "role",
    [
        "roles/..",
        "projects/fleet-demo-123456/roles/../../roles/owner",
        "roles/aiplatform.user?alt=media",
        "organizations/1234/roles/.hidden",
        42,
    ],
)
def test_a_role_of_an_unexpected_name_is_never_requested(role: object) -> None:
    # Threat model of the specification: a role name becomes part of a request path.
    binding = {
        "role": role,
        "members": ["serviceAccount:support-agent@fleet-demo-123456.iam.gserviceaccount.com"],
    }
    snapshot, transport = collect(with_bindings(binding))
    requested = {path for host, path, _ in transport.requests if host == "iam.googleapis.com"}
    assert requested == {
        "roles/aiplatform.user",
        "roles/aiplatform.reasoningEngineServiceAgent",
        "roles/aiplatform.viewer",
        f"projects/{PROJECT}/roles/servingReader",
    }
    found = gap_reason(snapshot, f"{SUPPORT}.roles")
    assert found is not None and ODD_ROLE in found.split("; ")
    assert roles(snapshot)[(SUPPORT, CLASSIFIER)] is AccessLevel.WRITE


def test_roles_over_the_limit_are_not_read_and_give_a_gap() -> None:
    # Specification, section 12: at most 100 roles are read in a run.
    member = "serviceAccount:support-agent@fleet-demo-123456.iam.gserviceaccount.com"
    names = [f"modelReader{number}" for number in range(101)]
    answers = with_bindings(
        *({"role": f"projects/{PROJECT}/roles/{name}", "members": [member]} for name in names)
    )
    answers.update(dict.fromkeys(names, fixture("servingReader")))
    snapshot, transport = collect(answers)
    assert len([host for host, _, _ in transport.requests if host == "iam.googleapis.com"]) == 100
    found = gap_reason(snapshot, f"{SUPPORT}.roles")
    assert found is not None and ROLE_LIMIT in found.split("; ")


@pytest.mark.parametrize(
    ("assets", "reason"),
    [
        pytest.param(
            ApiError(403, "PERMISSION_DENIED"),
            "assets.list failed: 403 PERMISSION_DENIED",
            id="denied",
        ),
        pytest.param({"readTime": "2026-12-24T10:00:00.000000Z"}, NO_POLICY, id="not-returned"),
    ],
)
def test_an_allow_policy_that_cannot_be_read_gives_gaps_and_no_relationship(
    assets: Any, reason: str
) -> None:
    # Specification, section 12.
    snapshot, _ = collect({**healthy(), "assets": assets})
    assert roles(snapshot) == {}
    for identity in (SUPPORT, SERVICE_AGENT, ISOLATED, SERVING):
        found = gap_reason(snapshot, f"{identity}.roles")
        assert found is not None and set(found.split("; ")) == {reason, ENDPOINT_POLICIES}


def test_models_without_an_endpoint_become_model_nodes() -> None:
    # Specification, section 13.
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    model = nodes[FORECASTER]
    assert isinstance(model, ModelDeployment)
    assert (model.name, model.key_access_enabled) == ("churn-forecaster", False)
    assert not any(scope.startswith(f"{FORECASTER}.") for scope in gap_scopes(snapshot))
    assert f"model/{PROJECT}/{LOCATION}/8888888888" not in nodes


def test_a_model_that_lists_its_deployment_is_served_when_endpoints_cannot_be_read() -> None:
    # Specification, section 13: a model whose deployedModels is not empty has an endpoint.
    snapshot, _ = collect({**healthy(), "endpoints": ApiError(403, "PERMISSION_DENIED")})
    ids = {node.id for node in snapshot.nodes}
    assert FORECASTER in ids
    assert f"model/{PROJECT}/{LOCATION}/8888888888" not in ids


def test_more_resources_than_the_limit_give_a_gap() -> None:
    transport = Recorded(healthy())
    snapshot = VertexCollector(PROJECT, [LOCATION], transport, WHEN, max_resources=1).collect()
    gap = next(gap for gap in snapshot.gaps if gap.scope.endswith("/reasoningEngines"))
    assert gap.reason == OVER_LIMIT
    assert len([node for node in snapshot.nodes if isinstance(node, Agent)]) == 1


@pytest.mark.parametrize("project", ["", "Has Caps", "short", "x" * 31, "p:domain", "../etc"])
def test_a_project_of_another_shape_is_refused_without_being_repeated(project: str) -> None:
    with pytest.raises(CollectionError) as caught:
        VertexCollector(project, [LOCATION])
    assert str(caught.value) == "a project id must look like my-project-123"


@pytest.mark.parametrize("location", ["", "Europe West", "europe-west4/../x", "eu_west"])
def test_a_location_of_another_shape_is_refused(location: str) -> None:
    with pytest.raises(CollectionError, match="location"):
        VertexCollector(PROJECT, [location])


def test_missing_google_auth_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    real = builtins.__import__

    def refuse(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("google"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    with pytest.raises(CollectionError) as caught:
        VertexCollector(PROJECT, [LOCATION], collected_at=WHEN).collect()
    assert str(caught.value) == INSTALL_HINT


def test_the_command_exits_with_2_when_the_project_is_malformed() -> None:
    result = CliRunner().invoke(
        app, ["collect", "vertex", "--project", "NOT VALID", "--location", LOCATION]
    )
    assert result.exit_code == 2
    assert "NOT VALID" not in result.output


def only_registry() -> dict[str, Any]:
    """A project with Google's MCP servers and no engine, endpoint or model, as in a live run."""
    empty: dict[str, Any] = {}
    return {
        **healthy(),
        "models": empty,
        "reasoningEngines": empty,
        "endpoints": empty,
    }


def test_one_gap_per_server_stands_for_the_unlisted_effects_of_all_its_tools() -> None:
    # A live run gave 891 gaps for 297 tools; the graph must still see each tool as unknown.
    from wardscape.graph.builder import build_graph

    snapshot, _ = collect(only_registry())
    tools = [node.id for node in snapshot.nodes if isinstance(node, Tool)]
    assert len(tools) == 4
    assert len([gap for gap in snapshot.gaps if gap.scope.endswith(".tool_effects")]) == 1
    graph = build_graph(snapshot)
    for tool in tools:
        assert {f"{tool}.reads", f"{tool}.writes", f"{tool}.sends_to"} <= graph.gap_scopes


def test_the_floor_setting_is_read_when_the_project_has_no_engine() -> None:
    # No engine was found, so the setting was never requested.
    _, transport = collect(only_registry())
    assert any(path.endswith("/floorSetting") for _, path, _ in transport.requests)
    denied = {**only_registry(), "floorSetting": ApiError(403, "PERMISSION_DENIED")}
    snapshot, _ = collect(denied)
    assert gap_reason(snapshot, f"app/{PROJECT}.prompt_attack_filter") == (
        "getFloorSetting failed: 403 PERMISSION_DENIED"
    )


def test_a_standalone_memory_bank_is_memory_without_an_agent_and_the_list_gap_is_named() -> None:
    # The Memory Bank of the project was neither found nor reported as a gap.
    listing = fixture("reasoningEngines-2")
    listing["reasoningEngines"].append(
        {
            "name": f"{PARENT}/reasoningEngines/8888888888888888888",
            "displayName": "Shared Bank",
            "contextSpec": {"memoryBankConfig": {"ttlConfig": {"defaultTtl": "86400s"}}},
        }
    )
    snapshot, _ = collect({**healthy(), "reasoningEngines?page-2": listing})
    bank = f"{PROJECT}/{LOCATION}/8888888888888888888"
    nodes = {node.id: node for node in snapshot.nodes}
    memory = nodes[f"memory/{bank}"]
    assert isinstance(memory, AgentMemory) and memory.retention_limited is True
    assert f"agent/{bank}" not in nodes
    assert gap_reason(snapshot, f"vertex/{PROJECT}/{LOCATION}/memoryBanks") == BANKS_UNLISTED


# Network exposure, request logging and threat protection of deployed models
#
# docs/specs/deployment-settings-collectors.md, sections 5 to 7. The fixture's first endpoint is
# peered with a network and logs requests; the second is public and logs nothing of its own.

PROJECT_ONLY = ["projects/123456789012"]
UNDER_ORGANIZATION = ["projects/123456789012", "organizations/1234"]


def settings(snapshot: Snapshot, model_id: str) -> tuple[Any, Any, Any]:
    model = next(node for node in snapshot.nodes if node.id == model_id)
    assert isinstance(model, ModelDeployment)
    return model.network_exposure, model.request_logging, model.threat_protection


def with_public_endpoint(answers: dict[str, Any], **changes: Any) -> dict[str, Any]:
    endpoints = fixture("endpoints")
    endpoints["endpoints"][1].update(changes)
    return {**answers, "endpoints": endpoints}


def audited(
    *log_configs: dict[str, Any],
    service: str = "allServices",
    ancestors: list[str] = PROJECT_ONLY,
) -> Any:
    """The project asset with these ancestors and one audit configuration, or none without logs."""
    assets = fixture("assets")
    project = assets["assets"][0]
    project["ancestors"] = ancestors
    if log_configs:
        project["iamPolicy"]["auditConfigs"] = [
            {"service": service, "auditLogConfigs": list(log_configs)}
        ]
    else:
        del project["iamPolicy"]["auditConfigs"]
    return assets


DATA_READ = {"logType": "DATA_READ"}


def test_an_endpoint_peered_with_a_network_is_private_and_its_name_is_dropped() -> None:
    snapshot, _ = collect()
    assert settings(snapshot, CLASSIFIER)[0] is NetworkExposure.PRIVATE
    assert gap_reason(snapshot, f"{CLASSIFIER}.network_exposure") is None
    assert "networks/" not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {
                "privateServiceConnectConfig": {
                    "enablePrivateServiceConnect": True,
                    "projectAllowlist": [f"{CANARY}-consumer"],
                }
            },
            id="Private Service Connect",
        ),
        pytest.param({"enablePrivateServiceConnect": True}, id="older Private Service Connect"),
    ],
)
def test_a_private_service_connect_endpoint_is_private(changes: dict[str, Any]) -> None:
    snapshot, _ = collect(with_public_endpoint(healthy(), **changes))
    assert settings(snapshot, FALLBACK)[0] is NetworkExposure.PRIVATE
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") is None
    assert CANARY not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        pytest.param({"network": 123456789012}, ENDPOINT_ODD, id="network not a name"),
        pytest.param(
            {"privateServiceConnectConfig": {"enablePrivateServiceConnect": "true"}},
            ENDPOINT_ODD,
            id="flag not a boolean",
        ),
    ],
)
def test_an_endpoint_with_a_network_setting_that_is_not_understood_has_an_unknown_exposure(
    changes: dict[str, Any], reason: str
) -> None:
    snapshot, _ = collect(with_public_endpoint(healthy(), **changes))
    assert settings(snapshot, FALLBACK)[0] is None
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") == reason


@pytest.mark.parametrize(
    "assets",
    [
        pytest.param(audited(DATA_READ), id="all services"),
        pytest.param(
            audited(DATA_READ, {"logType": "ADMIN_READ"}, service="aiplatform.googleapis.com"),
            id="Vertex AI",
        ),
        pytest.param(
            audited({"logType": "DATA_READ", "exemptedMembers": []}), id="no member exempt"
        ),
    ],
)
def test_data_access_audit_logs_for_every_caller_log_requests_to_a_public_endpoint(
    assets: Any,
) -> None:
    snapshot, _ = collect({**healthy(), "assets": assets})
    assert settings(snapshot, FALLBACK)[1] is True
    assert gap_reason(snapshot, f"{FALLBACK}.request_logging") is None


@pytest.mark.parametrize(
    "assets",
    [
        pytest.param(audited(), id="no audit configuration"),
        pytest.param(audited({"logType": "DATA_WRITE"}), id="only writes"),
        pytest.param(audited(DATA_READ, service="storage.googleapis.com"), id="another service"),
    ],
)
def test_a_project_without_data_access_audit_logs_does_not_log_requests(assets: Any) -> None:
    snapshot, _ = collect({**healthy(), "assets": assets})
    assert settings(snapshot, FALLBACK)[1] is False
    assert gap_reason(snapshot, f"{FALLBACK}.request_logging") is None


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        pytest.param(healthy(), AUDIT_EXEMPTS, id="exempted members"),
        pytest.param(
            with_public_endpoint(
                {**healthy(), "assets": audited()},
                predictRequestResponseLoggingConfig={"enabled": True, "samplingRate": 0.1},
            ),
            OTHER_LOGS,
            id="off with request-response logging",
        ),
        pytest.param(
            with_public_endpoint(
                {**healthy(), "assets": audited()},
                deployedModels=[{"id": "9999999999", "enableAccessLogging": True}],
            ),
            OTHER_LOGS,
            id="off with access logging",
        ),
        pytest.param(
            {**healthy(), "assets": audited({"logType": "DATA_READ", "exemptedMembers": "x"})},
            AUDIT_ODD,
            id="members not a list",
        ),
        pytest.param(
            {**healthy(), "assets": ApiError(403, "PERMISSION_DENIED")},
            "assets.list failed: 403 PERMISSION_DENIED",
            id="policy denied",
        ),
        pytest.param(
            {**healthy(), "assets": {"readTime": "2026-12-24T10:00:00.000000Z"}},
            NO_POLICY,
            id="policy not returned",
        ),
    ],
)
def test_request_logging_of_a_public_endpoint_that_the_policy_does_not_settle_is_unknown(
    answers: dict[str, Any], reason: str
) -> None:
    snapshot, _ = collect(answers)
    assert settings(snapshot, FALLBACK)[1] is None
    assert gap_reason(snapshot, f"{FALLBACK}.request_logging") == reason
    assert CANARY not in snapshot.model_dump_json()


def test_request_logging_of_a_private_endpoint_is_unknown_even_with_audit_logs_on() -> None:
    snapshot, _ = collect({**healthy(), "assets": audited(DATA_READ)})
    assert settings(snapshot, CLASSIFIER)[1] is None
    assert gap_reason(snapshot, f"{CLASSIFIER}.request_logging") == PRIVATE_AUDIT


def test_the_policy_is_read_for_audit_logs_when_no_identity_is_collected() -> None:
    endpoints = fixture("endpoints")
    del endpoints["endpoints"][0]["deployedModels"][0]["serviceAccount"]
    answers: dict[str, Any] = {
        **healthy(),
        "reasoningEngines": {"reasoningEngines": []},
        "endpoints": endpoints,
        "assets": audited(DATA_READ),
    }
    snapshot, transport = collect(answers)
    hosts = [host for host, _, _ in transport.requests]
    assert "cloudasset.googleapis.com" in hosts and "iam.googleapis.com" not in hosts
    assert settings(snapshot, FALLBACK)[1] is True


def test_every_deployed_model_has_an_unknown_threat_protection_and_placeholders_no_new_gap() -> (
    None
):
    snapshot, _ = collect()
    for model_id in (CLASSIFIER, FALLBACK):
        assert settings(snapshot, model_id)[2] is None
        assert gap_reason(snapshot, f"{model_id}.threat_protection") == NO_THREAT_DETECTION
    engine_model = f"model/{PROJECT}/{LOCATION}/1111111111111111111"
    for model_id in (engine_model, FORECASTER):
        assert settings(snapshot, model_id) == (None, None, None)
        for field in ("network_exposure", "request_logging", "threat_protection"):
            assert gap_reason(snapshot, f"{model_id}.{field}") is None


# VPC Service Controls and the audit configuration above the project
#
# docs/specs/vertex-collector.md, sections 14 and 15. The fixture's public endpoint is the
# FALLBACK model; the project is in an organization, and one enforced regular perimeter holds it,
# restricts Vertex AI and names an access level of two IP ranges.

WITH_FOLDER = ["projects/123456789012", "folders/5678", "organizations/1234"]
DENIED = ApiError(403, "PERMISSION_DENIED")
RANGES = ("203.0.113", "198.51.100")


def perimeters(*, status: dict[str, Any] | None = None, **changes: Any) -> dict[str, Any]:
    """The healthy answers with the project's perimeter changed (`status` is merged into it)."""
    listed = fixture("servicePerimeters")
    fleet = listed["servicePerimeters"][1]
    fleet.update(changes)
    fleet["status"].update(status or {})
    return {**healthy(), "servicePerimeters": listed}


def with_level(*conditions: dict[str, Any], **changes: Any) -> dict[str, Any]:
    levels = fixture("accessLevels")
    level = levels["accessLevels"][0]
    if conditions:
        level["basic"]["conditions"] = list(conditions)
    level.update(changes)
    return {**healthy(), "accessLevels": levels}


def exposure_of(answers: dict[str, Any]) -> tuple[Any, str | None]:
    snapshot, _ = collect(answers)
    return settings(snapshot, FALLBACK)[0], gap_reason(snapshot, f"{FALLBACK}.network_exposure")


def test_a_public_endpoint_in_an_enforced_perimeter_that_restricts_vertex_ai_is_restricted() -> (
    None
):
    exposure, reason = exposure_of(healthy())
    assert exposure is NetworkExposure.RESTRICTED
    assert reason is None


def test_a_perimeter_without_access_levels_restricts_too() -> None:
    assert exposure_of(perimeters(status={"accessLevels": []}))[0] is NetworkExposure.RESTRICTED


def test_a_perimeter_that_holds_a_folder_above_the_project_holds_the_project() -> None:
    answers = perimeters(status={"resources": ["folders/5678"]})
    answers["assets"] = audited(ancestors=WITH_FOLDER)
    assert exposure_of(answers)[0] is NetworkExposure.RESTRICTED


@pytest.mark.parametrize(
    "answers",
    [
        pytest.param(
            perimeters(status={"resources": ["projects/210987654322"]}), id="other project"
        ),
        pytest.param(
            perimeters(status={"restrictedServices": ["storage.googleapis.com"]}),
            id="does not restrict Vertex AI",
        ),
        pytest.param(
            {**healthy(), "accessPolicies": {}, "servicePerimeters": {}}, id="no access policy"
        ),
        pytest.param(
            {**healthy(), "servicePerimeters": {"servicePerimeters": []}}, id="no perimeter"
        ),
    ],
)
def test_a_public_endpoint_that_no_enforced_perimeter_restricts_is_public(
    answers: dict[str, Any],
) -> None:
    exposure, reason = exposure_of(answers)
    assert exposure is NetworkExposure.PUBLIC
    assert reason is None


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        pytest.param(
            perimeters(
                useExplicitDryRunSpec=True,
                status={"resources": []},
                spec={"resources": ["projects/123456789012"]},
            ),
            PERIMETER_DRY_RUN,
            id="dry run only",
        ),
        pytest.param(
            perimeters(perimeterType="PERIMETER_TYPE_BRIDGE"), PERIMETER_BRIDGE, id="bridge"
        ),
        pytest.param(
            perimeters(status={"ingressPolicies": [{"title": "CANARY-9c2d"}]}),
            PERIMETER_INGRESS,
            id="ingress policy",
        ),
        pytest.param(
            perimeters(status={"accessLevels": [f"{POLICY}/accessLevels/missing"]}),
            PERIMETER_LEVEL,
            id="level not listed",
        ),
        pytest.param(
            perimeters(
                status={"accessLevels": ["accessPolicies/1/accessLevels/CANARY_9c2d_office"]}
            ),
            PERIMETER_LEVEL,
            id="level of another policy",
        ),
        pytest.param(
            with_level(
                {"ipSubnetworks": ["203.0.113.0/24"], "members": ["user:CANARY-9c2d@example.com"]}
            ),
            PERIMETER_LEVEL,
            id="level with members",
        ),
        pytest.param(
            with_level({"ipSubnetworks": ["203.0.113.0/24"], "regions": ["DE"]}),
            PERIMETER_LEVEL,
            id="level with regions",
        ),
        pytest.param(
            with_level(
                {"ipSubnetworks": ["203.0.113.0/24"], "devicePolicy": {"requireScreenlock": True}}
            ),
            PERIMETER_LEVEL,
            id="level with a device policy",
        ),
        pytest.param(
            with_level({"ipSubnetworks": ["203.0.113.0/24"], "negate": True}),
            PERIMETER_LEVEL,
            id="level that negates the ranges",
        ),
        pytest.param(
            with_level({"requiredAccessLevels": [f"{POLICY}/accessLevels/other"]}),
            PERIMETER_LEVEL,
            id="level that needs another level",
        ),
        pytest.param(
            with_level({"ipSubnetworks": ["0.0.0.0/0"]}), PERIMETER_LEVEL, id="every IPv4"
        ),
        pytest.param(with_level({"ipSubnetworks": ["::/0"]}), PERIMETER_LEVEL, id="every IPv6"),
        pytest.param(
            with_level({"ipSubnetworks": ["CANARY-9c2d"]}), PERIMETER_LEVEL, id="no range"
        ),
        pytest.param(
            with_level(basic=None, custom={"expr": {"expression": "CANARY-9c2d"}}),
            PERIMETER_LEVEL,
            id="custom level",
        ),
        pytest.param(perimeters(status={"restrictedServices": "x"}), PERIMETER_ODD, id="services"),
        pytest.param(perimeters(perimeterType="CANARY-9c2d"), PERIMETER_ODD, id="unknown type"),
        pytest.param(perimeters(status={"resources": "projects/1"}), PERIMETER_ODD, id="resources"),
        pytest.param(
            {**healthy(), "accessPolicies": {"accessPolicies": [{"name": "x"}]}},
            PERIMETER_ODD,
            id="policy name",
        ),
    ],
)
def test_a_perimeter_that_is_not_understood_leaves_the_exposure_unknown(
    answers: dict[str, Any], reason: str
) -> None:
    exposure, found = exposure_of(answers)
    assert exposure is None
    assert found == reason


def test_two_regular_perimeters_that_hold_the_project_leave_the_exposure_unknown() -> None:
    answers = perimeters()
    listed = answers["servicePerimeters"]
    listed["servicePerimeters"][0]["status"]["resources"].append("projects/123456789012")
    assert exposure_of(answers) == (None, PERIMETER_MANY)


@pytest.mark.parametrize(
    ("kind", "operation"),
    [
        ("accessPolicies", "accessPolicies.list"),
        ("servicePerimeters", "servicePerimeters.list"),
        ("accessLevels", "accessLevels.list"),
    ],
)
def test_a_denied_perimeter_read_is_a_gap_naming_the_operation_and_the_status(
    kind: str, operation: str
) -> None:
    snapshot, _ = collect({**healthy(), kind: DENIED})
    reason = f"{operation} failed: 403 PERMISSION_DENIED"
    assert settings(snapshot, FALLBACK)[0] is None
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") == reason
    assert gap_reason(snapshot, f"vertex/{PROJECT}/organization/{kind}") == reason
    assert CANARY not in snapshot.model_dump_json()


def test_more_policies_than_the_limit_leave_the_exposure_unknown() -> None:
    many = {"accessPolicies": [{"name": f"accessPolicies/{number}"} for number in range(1, 52)]}
    snapshot, _ = collect({**healthy(), "accessPolicies": many})
    assert settings(snapshot, FALLBACK)[0] is None
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") == PERIMETER_LIMIT
    assert gap_reason(snapshot, f"vertex/{PROJECT}/organization/accessPolicies") == PERIMETER_LIMIT


def test_a_project_without_an_organization_is_public_and_nothing_above_it_is_read() -> None:
    answers = {**healthy(), "assets": audited(DATA_READ, ancestors=PROJECT_ONLY)}
    snapshot, transport = collect(answers)
    assert settings(snapshot, FALLBACK)[0] is NetworkExposure.PUBLIC
    assert not [host for host, _, _ in transport.requests if host == ACM]
    assert not [path for _, path, _ in transport.requests if path.endswith("batchGetAssetsHistory")]


@pytest.mark.parametrize(
    "ancestors",
    [
        pytest.param(["projects/123456789012", "folders/5678"], id="folder without organization"),
        pytest.param(["folders/5678", "organizations/1234"], id="no project first"),
        pytest.param(["projects/123456789012", "buckets/1", "organizations/1234"], id="odd name"),
        pytest.param([], id="empty"),
    ],
)
def test_ancestors_that_are_not_understood_leave_exposure_and_audit_unknown(
    ancestors: list[str],
) -> None:
    answers = {**healthy(), "assets": audited(DATA_READ, ancestors=ancestors)}
    snapshot, transport = collect(answers)
    assert settings(snapshot, FALLBACK)[:2] == (None, None)
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") == ANCESTORS_ODD
    assert not [host for host, _, _ in transport.requests if host == ACM]


def test_a_private_endpoint_stays_private_whatever_the_perimeters_say() -> None:
    snapshot, _ = collect({**healthy(), "accessPolicies": DENIED})
    assert settings(snapshot, CLASSIFIER)[0] is NetworkExposure.PRIVATE
    assert gap_reason(snapshot, f"{CLASSIFIER}.network_exposure") is None


def test_a_dedicated_public_endpoint_is_never_restricted_because_perimeters_do_not_cover_it() -> (
    None
):
    # Google's table of endpoint types: VPC Service Controls is not supported for them.
    dedicated = with_public_endpoint(healthy(), dedicatedEndpointEnabled=True)
    assert exposure_of(dedicated) == (None, DEDICATED_ENDPOINT)
    open_perimeter = perimeters(status={"restrictedServices": ["storage.googleapis.com"]})
    assert exposure_of(with_public_endpoint(open_perimeter, dedicatedEndpointEnabled=True)) == (
        NetworkExposure.PUBLIC,
        None,
    )
    assert exposure_of(with_public_endpoint(healthy(), dedicatedEndpointEnabled=False))[0] is (
        NetworkExposure.RESTRICTED
    )


def test_a_dedicated_endpoint_flag_that_is_not_a_boolean_leaves_the_exposure_unknown() -> None:
    answers = with_public_endpoint(healthy(), dedicatedEndpointEnabled="true")
    assert exposure_of(answers) == (None, ENDPOINT_ODD)


class FailedSession:
    """The signed session, refusing every request with a message that holds a canary."""

    class Response:
        status_code = 403

        def json(self) -> Any:
            return {
                "error": {
                    "code": 403,
                    "message": f"{CANARY} permission denied on accessPolicies/{CANARY}",
                    "status": "PERMISSION_DENIED",
                }
            }

    def get(self, url: str, params: Mapping[str, str], timeout: int) -> Any:
        return self.Response()


def test_the_message_of_a_refused_call_never_reaches_the_gap_or_the_snapshot() -> None:
    transport = _GoogleTransport.__new__(_GoogleTransport)
    transport._session = FailedSession()  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(ApiError) as refused:
        transport.get(ACM, "accessPolicies", {"parent": "organizations/1234"})
    assert (refused.value.http_status, refused.value.status) == (403, "PERMISSION_DENIED")
    snapshot = VertexCollector(PROJECT, [LOCATION], _Refusing(healthy()), WHEN).collect()
    assert gap_reason(snapshot, f"vertex/{PROJECT}/organization/accessPolicies") == (
        "accessPolicies.list failed: 403 PERMISSION_DENIED"
    )
    assert CANARY not in snapshot.model_dump_json()


class _Refusing(Recorded):
    """Recorded answers, except that the access policies come from the refused session."""

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        if host == ACM and path == "accessPolicies":
            real = _GoogleTransport.__new__(_GoogleTransport)
            real._session = FailedSession()  # pyright: ignore[reportPrivateUsage]
            return real.get(host, path, params)
        return super().get(host, path, params)


def test_a_perimeter_that_cannot_be_read_is_unknown_when_the_policy_is_not_read_at_all() -> None:
    snapshot, _ = collect({**healthy(), "assets": DENIED})
    assert gap_reason(snapshot, f"{FALLBACK}.network_exposure") == (
        "assets.list failed: 403 PERMISSION_DENIED"
    )
    assert gap_reason(snapshot, f"vertex/{PROJECT}/allowPolicy") == (
        "assets.list failed: 403 PERMISSION_DENIED"
    )


def test_the_organization_is_read_once_per_run_with_no_deployed_model() -> None:
    answers: dict[str, Any] = {
        **healthy(),
        "endpoints": {"endpoints": []},
        "assets": audited(ancestors=WITH_FOLDER),
    }
    transport = Recorded(answers)
    VertexCollector(PROJECT, [LOCATION, "us-central1"], transport, WHEN).collect()
    org_calls = [
        (host, path)
        for host, path, _ in transport.requests
        if host == ACM or path.endswith("batchGetAssetsHistory")
    ]
    assert org_calls == [
        ("cloudasset.googleapis.com", "organizations/1234:batchGetAssetsHistory"),
        ("cloudasset.googleapis.com", "organizations/1234:batchGetAssetsHistory"),
        (ACM, "accessPolicies"),
        (ACM, f"{POLICY}/servicePerimeters"),
        (ACM, f"{POLICY}/accessLevels"),
    ]
    assert transport.requests[-1][2] == {"pageSize": "100"}
    parents = [params for _, path, params in transport.requests if path == "accessPolicies"]
    assert parents == [{"parent": "organizations/1234", "pageSize": "100"}]
    history = [
        params for _, path, params in transport.requests if path.endswith("batchGetAssetsHistory")
    ]
    assert [params["assetNames"] for params in history] == [
        "//cloudresourcemanager.googleapis.com/folders/5678",
        "//cloudresourcemanager.googleapis.com/organizations/1234",
    ]
    assert {params["contentType"] for params in history} == {"IAM_POLICY"}
    assert all("readTimeWindow.startTime" not in params for params in history)


def test_a_denied_organization_read_with_no_deployed_model_is_still_a_gap() -> None:
    answers: dict[str, Any] = {
        **healthy(),
        "endpoints": {"endpoints": []},
        "accessPolicies": DENIED,
        "history:organizations/1234": DENIED,
    }
    snapshot, _ = collect(answers)
    assert gap_scopes(snapshot) >= {
        f"vertex/{PROJECT}/organization/accessPolicies",
        f"vertex/{PROJECT}/organization/auditConfigs",
    }


def test_nothing_of_the_perimeters_or_the_audit_levels_reaches_the_snapshot() -> None:
    answers = {**healthy(), "assets": audited(ancestors=WITH_FOLDER)}
    snapshot, _ = collect(answers)
    text = snapshot.model_dump_json()
    for kept in (
        "CANARY",
        "9988776655",
        "accessPolicies/",
        "203.0.113",
        "198.51.100",
        "210987654321",
    ):
        assert kept not in text
    assert snapshot.schema_version == "0.8"


# Audit configuration of the folders and the organization above the project.

ENABLED_ABOVE = [
    {"service": "allServices", "auditLogConfigs": [{"logType": "DATA_READ"}]},
]
EXEMPTING = [
    {
        "service": "aiplatform.googleapis.com",
        "auditLogConfigs": [
            {"logType": "DATA_READ", "exemptedMembers": ["user:CANARY-9c2d-exempt@example.com"]}
        ],
    }
]


def above(*, folder: Any = None, organization: Any = None, project: Any = None) -> dict[str, Any]:
    """The healthy answers with `auditConfigs` at each level; `project` is as in `audited`."""
    answers = {**healthy(), "assets": project or audited(ancestors=WITH_FOLDER)}
    for key, name, configs in (
        ("history:folders/5678", "history-folders", folder),
        ("history:organizations/1234", "history-organizations", organization),
    ):
        recorded = fixture(name)
        if isinstance(configs, Exception):
            answers[key] = configs
            continue
        if configs is not None:
            recorded["assets"][0]["asset"]["iamPolicy"]["auditConfigs"] = configs
        answers[key] = recorded
    return answers


def logging_of(answers: dict[str, Any]) -> tuple[Any, str | None]:
    snapshot, _ = collect(answers)
    return settings(snapshot, FALLBACK)[1], gap_reason(snapshot, f"{FALLBACK}.request_logging")


@pytest.mark.parametrize(
    "answers",
    [
        pytest.param(above(organization=ENABLED_ABOVE), id="organization enables"),
        pytest.param(above(folder=ENABLED_ABOVE), id="folder enables"),
        pytest.param(
            above(project=audited(DATA_READ, ancestors=WITH_FOLDER)), id="project enables"
        ),
        pytest.param(
            above(
                organization=ENABLED_ABOVE,
                project=audited({"logType": "DATA_WRITE"}, ancestors=WITH_FOLDER),
            ),
            id="a lower level that lists only writes does not turn reads off",
        ),
    ],
)
def test_a_level_that_enables_data_access_logs_with_no_exemption_anywhere_logs_requests(
    answers: dict[str, Any],
) -> None:
    assert logging_of(answers) == (True, None)


def test_no_level_that_enables_data_access_logs_means_off_when_every_level_was_read() -> None:
    assert logging_of(above(project=audited(ancestors=WITH_FOLDER))) == (False, None)


@pytest.mark.parametrize(
    "answers",
    [
        pytest.param(
            above(organization=EXEMPTING, project=audited(DATA_READ, ancestors=WITH_FOLDER)),
            id="organization",
        ),
        pytest.param(above(folder=EXEMPTING, organization=ENABLED_ABOVE), id="folder"),
        pytest.param(above(folder=EXEMPTING), id="folder that is the only level with logs"),
    ],
)
def test_an_exemption_at_any_level_leaves_request_logging_unknown(answers: dict[str, Any]) -> None:
    logged, reason = logging_of(answers)
    assert logged is None
    assert reason == AUDIT_EXEMPTS


def test_an_ancestor_that_is_denied_is_a_gap_naming_the_operation_and_the_status() -> None:
    answers = above(organization=DENIED, project=audited(DATA_READ, ancestors=WITH_FOLDER))
    snapshot, _ = collect(answers)
    reason = "batchGetAssetsHistory failed: 403 PERMISSION_DENIED"
    assert settings(snapshot, FALLBACK)[1] is None
    assert gap_reason(snapshot, f"{FALLBACK}.request_logging") == reason
    assert gap_reason(snapshot, f"vertex/{PROJECT}/organization/auditConfigs") == reason
    assert CANARY not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("recorded", "reason"),
    [
        pytest.param({}, ANCESTOR_POLICY_MISSING, id="no asset"),
        pytest.param(
            {"assets": [{"asset": {"name": "//x/folders/9"}}]},
            ANCESTOR_POLICY_MISSING,
            id="another asset",
        ),
        pytest.param(
            {"assets": [{"asset": {"name": "//cloudresourcemanager.googleapis.com/folders/5678"}}]},
            ANCESTOR_POLICY_MISSING,
            id="no policy",
        ),
    ],
)
def test_an_ancestor_whose_policy_is_not_returned_is_not_read_as_having_no_logs(
    recorded: dict[str, Any], reason: str
) -> None:
    answers = above(project=audited(ancestors=WITH_FOLDER))
    answers["history:folders/5678"] = recorded
    assert logging_of(answers) == (None, reason)


def test_an_audit_configuration_of_another_shape_at_an_ancestor_is_unknown() -> None:
    answers = above(organization=[{"service": 7, "auditLogConfigs": []}])
    assert logging_of(answers) == (None, AUDIT_ODD)


def test_other_request_logging_still_needs_every_level_read_before_off() -> None:
    answers = with_public_endpoint(
        above(project=audited(ancestors=WITH_FOLDER)),
        predictRequestResponseLoggingConfig={"enabled": True},
    )
    assert logging_of(answers) == (None, OTHER_LOGS)
