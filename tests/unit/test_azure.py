"""The Azure AI Foundry collector, against responses written from Microsoft's public reference.

Intent: step G of docs/specs/mcp-delegation-memory.md and the Azure collector gaps that TODO.md
listed after phase 2, specified in docs/specs/azure-foundry-collector.md. No test calls Azure. The
fixtures in tests/unit/azure use the field names of the Cognitive Services management list
operations (2025-06-01, content filter policies, network settings and Defender for AI settings
included), the diagnostic settings list of Microsoft.Insights (2021-05-01-preview), the role
assignment list of Microsoft.Authorization (2022-04-01) and the Foundry Agent Service `/agents`
operation (v1) with its tool definitions; CANARY-7b1e marks every field that the collector must
drop. The `support` project carries the name `<account>/<project>` that a live subscription
returned; `bare` keeps the plain name of Microsoft's examples.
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
from wardscape.collectors.azure import (
    FILTERS_UNREAD,
    FOREIGN_LINK,
    INDEX_CONTENT,
    INSTALL_HINT,
    NO_POLICY,
    NOT_STATED,
    ODD_NAME,
    OVER_LIMIT,
    PARTIAL_POLICY,
    SCOPES_DIFFER,
    TOOL_EFFECT,
    UNKNOWN_SCOPE,
    UNLISTED_POLICY,
    ApiError,
    AzureFoundryCollector,
)
from wardscape.collectors.azure_definition import (
    A2A,
    API_ORIGIN,
    APPLICATION_RUNS_CALLS,
    HARNESS,
    HOSTED,
    OTHER_KIND,
    SERVER_ORIGIN,
    SERVER_RUNS_CALLS,
    SERVER_TOOLS,
    SKILLS,
    TWICE,
    UNREADABLE,
    WORKFLOW,
    approval_of,
    read_definition,
)
from wardscape.collectors.azure_roles import CONDITION, OTHER_ROLE, PART_OF_ACCOUNT
from wardscape.collectors.azure_settings import (
    DEFENDER_MODEL,
    DEFENDER_UNCLEAR,
    DEFENDER_UNREAD,
    DEFENDER_UNSTATED,
    DIAGNOSTICS_UNREAD,
    NETWORK_UNSTATED,
    NO_DEFAULT_ACTION,
    NO_DESTINATION,
    ODD_LOCAL_AUTH,
    ODD_RULE,
    ODD_SETTING,
    OTHER_GROUP,
    PROPERTIES_UNSTATED,
    defender_state,
    network_exposure,
    request_logging,
)
from wardscape.collectors.base import CollectionError
from wardscape.engine import analyze
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    AgentMemory,
    Approval,
    ExternalInput,
    Identity,
    KnowledgeSource,
    McpServer,
    McpTransport,
    MemoryScope,
    ModelDeployment,
    NetworkExposure,
    Node,
    Tool,
    ToolEffect,
    ToolOrigin,
    Trust,
)
from wardscape.model.snapshot import Snapshot

FIXTURES = Path(__file__).parent / "azure"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)
SUBSCRIPTION = "00000000-1111-2222-3333-444444444444"
GROUP = "fleet-rg"
CANARY = "CANARY-7b1e"
BASE = (
    f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
    "/providers/Microsoft.CognitiveServices/accounts"
)
AGENT_HOST = "fleet-foundry.services.ai.azure.com"
PROJECT_PRINCIPAL = "bbbbbbbb-0000-0000-0000-000000000002"
HOSTED_PRINCIPAL = "cccccccc-0000-0000-0000-000000000003"
ROLE_FIXTURES = {
    f"assignedTo('{PROJECT_PRINCIPAL}')": "roleAssignments-project",
    f"assignedTo('{HOSTED_PRINCIPAL}')": "roleAssignments-hosted",
}
PROMPT = "agent/fleet-foundry/support/prompt-agent"
STRAY = "agent/fleet-foundry/support/unknown-model-agent"
TOOL = "tool/fleet-foundry/support/prompt-agent/"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / f"{name}.json").read_text())


class Recorded:
    """Answers `GET` requests with recorded bodies and remembers every request.

    Every account lists the same deployments, content filter policies, diagnostic settings and
    Defender for AI settings; only `fleet-foundry` has projects, and only its `support` project has
    agents. Role assignments are answered by the
    principal that the `$filter` names.
    """

    def __init__(self, overrides: Mapping[str, Any] | None = None) -> None:
        # Keyed by the last path segment, "<kind>?<page>" for a later page; an error is raised.
        self.overrides = overrides or {}
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def get(self, host: str, path: str, params: Mapping[str, str]) -> Any:
        self.requests.append((host, path, dict(params)))
        kind = path.rsplit("/", 1)[-1]
        page = params.get("$skiptoken") or params.get("after")
        key = f"{kind}?{page}" if page else kind
        if key in self.overrides:
            answer = self.overrides[key]
            if isinstance(answer, Exception):
                raise answer
            return answer
        if kind == "accounts":
            return fixture("accounts-2" if page else "accounts")
        if kind == "deployments":
            return fixture("deployments")
        if kind in ("raiPolicies", "diagnosticSettings", "defenderForAISettings"):
            return fixture(kind)
        if kind == "roleAssignments":
            return fixture(ROLE_FIXTURES[params["$filter"]])
        if kind == "projects":
            return fixture("projects") if "/fleet-foundry/" in path else {"value": []}
        if kind == "agents":
            if host != AGENT_HOST or "/support/" not in path:
                return {"data": [], "has_more": False}
            return fixture("agents-2" if page else "agents-1")
        raise AssertionError(path)


def collect(
    overrides: Mapping[str, Any] | None = None,
    accounts: tuple[str, ...] = (),
    max_resources: int = 500,
) -> tuple[Snapshot, Recorded]:
    transport = Recorded(overrides)
    snapshot = AzureFoundryCollector(
        SUBSCRIPTION, GROUP, accounts, transport, WHEN, max_resources
    ).collect()
    return snapshot, transport


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in snapshot.edges if edge.kind is kind}


def gap_scopes(snapshot: Snapshot) -> set[str]:
    return {gap.scope for gap in snapshot.gaps}


def reasons(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def nodes(snapshot: Snapshot) -> dict[str, Node]:
    return {node.id: node for node in snapshot.nodes}


def one_agent(definition: dict[str, Any], overrides: Mapping[str, Any] | None = None) -> Snapshot:
    """`fleet-foundry` with one project, `support`, which holds one agent with this definition."""
    agent = {"name": "solo", "versions": {"latest": {"definition": definition}}}
    snapshot, _ = collect(
        {
            "projects": {"value": [fixture("projects")["value"][0]]},
            "agents": {"data": [agent], "has_more": False},
            **(overrides or {}),
        },
        accounts=("fleet-foundry",),
    )
    return snapshot


def test_agents_become_agents_that_run_as_their_own_or_their_projects_identity() -> None:
    snapshot, _ = collect()
    nodes = {node.id: node for node in snapshot.nodes}
    hosted = "agent/fleet-foundry/support/hosted-agent"
    prompt = "agent/fleet-foundry/support/prompt-agent"
    stray = "agent/fleet-foundry/support/unknown-model-agent"

    assert {node.id for node in snapshot.nodes if isinstance(node, Agent)} == {
        hosted,
        prompt,
        stray,
    }
    assert edges(snapshot, EdgeKind.CONTAINS) == {
        ("app/fleet-foundry", agent) for agent in (hosted, prompt, stray)
    }
    assert edges(snapshot, EdgeKind.RUNS_AS) == {
        (hosted, "identity/cccccccc-0000-0000-0000-000000000003"),
        (prompt, "identity/bbbbbbbb-0000-0000-0000-000000000002"),
        (stray, "identity/bbbbbbbb-0000-0000-0000-000000000002"),
    }
    identity = nodes["identity/cccccccc-0000-0000-0000-000000000003"]
    assert isinstance(identity, Identity)
    assert identity.name == "cccccccc-0000-0000-0000-000000000003"
    assert "bad name!" not in snapshot.model_dump_json()
    assert "azure/fleet-foundry/agents/support" in gap_scopes(snapshot)


def test_an_agent_without_any_identity_is_a_gap() -> None:
    nameless = {
        "agents": {"data": [{"name": "orphan"}], "has_more": False},
        "projects": {"value": [{"name": "support"}]},
    }
    snapshot, _ = collect(nameless, accounts=("fleet-foundry",))
    assert edges(snapshot, EdgeKind.RUNS_AS) == set()
    assert "agent/fleet-foundry/support/orphan.identity" in gap_scopes(snapshot)


@pytest.mark.parametrize("name", ["support", "fleet-foundry/support", "Fleet-Foundry/support"])
def test_a_project_is_read_whether_azure_names_it_with_its_account_or_alone(name: str) -> None:
    project = {**fixture("projects")["value"][0], "name": name}
    snapshot, transport = collect({"projects": {"value": [project]}}, accounts=("fleet-foundry",))
    assert (AGENT_HOST, "/api/projects/support/agents") in [
        (host, path) for host, path, _ in transport.requests
    ]
    assert PROMPT in nodes(snapshot)
    assert (PROMPT, f"identity/{PROJECT_PRINCIPAL}") in edges(snapshot, EdgeKind.RUNS_AS)
    assert "azure/fleet-foundry/projects" not in gap_scopes(snapshot)


@pytest.mark.parametrize(
    "name",
    [
        "open-foundry/support",
        "fleet-foundry/support/extra",
        "/support",
        "fleet-foundry/",
        "fleet-foundry/bad name!",
        "bad name!",
    ],
)
def test_a_project_name_of_another_account_or_shape_is_skipped_with_a_gap(name: str) -> None:
    snapshot, transport = collect(
        {"projects": {"value": [{"name": name}]}}, accounts=("fleet-foundry",)
    )
    assert reasons(snapshot)["azure/fleet-foundry/projects"] == ODD_NAME
    assert all(host != AGENT_HOST for host, _, _ in transport.requests)
    assert not any(isinstance(node, Agent) for node in snapshot.nodes)


def test_what_a_hosted_agent_chooses_in_its_code_is_a_gap_never_an_empty_list() -> None:
    snapshot, _ = collect()
    agent = "agent/fleet-foundry/support/hosted-agent"
    found = reasons(snapshot)
    for field in ("tools", "knowledge", "delegates_to", "reads_memory", "writes_memory"):
        assert found[f"{agent}.{field}"] == HOSTED
    assert agent in analyze(snapshot).memory_unjudged_agents
    for field in ("users", "inputs", "guardrail"):
        assert found[f"{agent}.{field}"] == NOT_STATED
    # The fixture's hosted definition names an MCP tool, which the service does not run for it.
    assert {edge.kind for edge in snapshot.edges if edge.source == agent} == {
        EdgeKind.RUNS_AS,
        EdgeKind.USES_MODEL,
    }


def test_an_agent_uses_the_deployment_its_definition_names_else_has_a_model_gap() -> None:
    snapshot, _ = collect()
    assert edges(snapshot, EdgeKind.USES_MODEL) == {
        ("agent/fleet-foundry/support/hosted-agent", "model/fleet-foundry/gpt4o-main"),
        ("agent/fleet-foundry/support/prompt-agent", "model/fleet-foundry/mini"),
    }
    scopes = gap_scopes(snapshot)
    assert "agent/fleet-foundry/support/unknown-model-agent.models" in scopes
    assert "agent/fleet-foundry/support/hosted-agent.models" not in scopes


def test_deployments_report_key_access_from_the_account() -> None:
    snapshot, _ = collect()
    found = nodes(snapshot)
    keyless = found["model/fleet-foundry/gpt4o-main"]
    keyed = found["model/open-foundry/gpt4o-main"]
    unset = found["model/unstated-foundry/gpt4o-main"]

    assert isinstance(keyless, ModelDeployment) and keyless.name == "gpt-4o"
    assert isinstance(keyed, ModelDeployment) and isinstance(unset, ModelDeployment)
    assert (keyless.key_access_enabled, keyed.key_access_enabled) == (False, True)
    # An account that never set disableLocalAuth accepts keys.
    assert unset.key_access_enabled is True
    for account in ("fleet-foundry", "open-foundry", "unstated-foundry"):
        assert f"model/{account}/gpt4o-main.key_access_enabled" not in gap_scopes(snapshot)
    # A deployment name with a space is skipped with a gap.
    assert "model/fleet-foundry/no model block" not in found
    assert "azure/fleet-foundry/deployments" in gap_scopes(snapshot)


def test_only_foundry_accounts_are_read() -> None:
    snapshot, transport = collect()
    assert not any("legacy-openai" in node.id for node in snapshot.nodes)
    assert not any("legacy-openai" in path for _, path, _ in transport.requests)


def test_the_account_option_limits_the_run() -> None:
    snapshot, transport = collect(accounts=("open-foundry",))
    assert {node.id for node in snapshot.nodes if isinstance(node, ModelDeployment)} == {
        "model/open-foundry/gpt4o-main",
        "model/open-foundry/mini",
    }
    assert not any("fleet-foundry" in path for _, path, _ in transport.requests)


def test_only_get_requests_of_the_list_calls_are_made_and_pages_are_followed() -> None:
    _, transport = collect(accounts=("fleet-foundry",))
    roles = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
    roles += "/providers/Microsoft.Authorization/roleAssignments"
    assert [(host, path.removeprefix(BASE)) for host, path, _ in transport.requests] == [
        ("management.azure.com", ""),
        ("management.azure.com", ""),
        ("management.azure.com", "/fleet-foundry/deployments"),
        ("management.azure.com", "/fleet-foundry/raiPolicies"),
        (
            "management.azure.com",
            "/fleet-foundry/providers/Microsoft.Insights/diagnosticSettings",
        ),
        ("management.azure.com", "/fleet-foundry/defenderForAISettings"),
        ("management.azure.com", "/fleet-foundry/projects"),
        (AGENT_HOST, "/api/projects/support/agents"),
        (AGENT_HOST, "/api/projects/support/agents"),
        (AGENT_HOST, "/api/projects/bare/agents"),
        ("management.azure.com", roles),
        ("management.azure.com", roles),
    ]
    assert transport.requests[1][2]["$skiptoken"] == "page-2"
    assert transport.requests[0][2] == {"api-version": "2025-06-01"}
    assert transport.requests[3][2] == {"api-version": "2025-06-01"}
    assert transport.requests[4][2] == {"api-version": "2021-05-01-preview"}
    assert transport.requests[5][2] == {"api-version": "2025-06-01"}
    assert transport.requests[8][2] == {
        "api-version": "v1",
        "limit": "100",
        "after": "Hosted-Agent",
    }
    assert [params for _, _, params in transport.requests[10:]] == [
        {"api-version": "2022-04-01", "$filter": f"assignedTo('{PROJECT_PRINCIPAL}')"},
        {"api-version": "2022-04-01", "$filter": f"assignedTo('{HOSTED_PRINCIPAL}')"},
    ]


def test_a_page_link_to_another_host_is_not_followed() -> None:
    first = {**fixture("accounts"), "nextLink": "https://evil.example/accounts?api-version=x"}
    snapshot, transport = collect({"accounts": first})
    assert all(host != "evil.example" for host, _, _ in transport.requests)
    assert any(
        gap.scope == f"azure/{GROUP}/accounts" and gap.reason == FOREIGN_LINK
        for gap in snapshot.gaps
    )


def test_dropped_fields_never_reach_the_snapshot() -> None:
    snapshot, _ = collect()
    assert CANARY not in snapshot.model_dump_json()


def test_a_denied_call_is_a_gap_naming_the_operation_and_the_status() -> None:
    denied = ApiError(403, "AuthorizationFailed")
    snapshot, _ = collect({"projects": denied}, accounts=("fleet-foundry",))
    gap = next(gap for gap in snapshot.gaps if gap.scope.endswith("/projects"))
    assert gap.scope == "azure/fleet-foundry/projects"
    assert gap.reason == "projects.list failed: 403 AuthorizationFailed"
    assert not any(isinstance(node, Agent) for node in snapshot.nodes)
    assert any(isinstance(node, ModelDeployment) for node in snapshot.nodes)


def test_credentials_that_are_refused_stop_the_run() -> None:
    with pytest.raises(CollectionError, match="credentials were refused"):
        collect({"accounts": ApiError(401, "InvalidAuthenticationToken")})


def test_an_unreadable_resource_group_stops_the_run() -> None:
    with pytest.raises(CollectionError, match="accounts of the resource group"):
        collect({"accounts": ApiError(404, "ResourceGroupNotFound")})


def test_an_account_where_nothing_can_be_read_stops_the_run() -> None:
    denied = ApiError(403, "AuthorizationFailed")
    with pytest.raises(CollectionError, match="no resource kind"):
        collect({"deployments": denied, "projects": denied}, accounts=("open-foundry",))


def test_more_resources_than_the_limit_give_a_gap() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",), max_resources=1)
    gap = next(gap for gap in snapshot.gaps if gap.scope == "azure/fleet-foundry/deployments")
    assert gap.reason == OVER_LIMIT
    assert len([node for node in snapshot.nodes if isinstance(node, ModelDeployment)]) == 1


@pytest.mark.parametrize("subscription", ["", "not-a-guid", f"{SUBSCRIPTION}/../x"])
def test_a_subscription_of_another_shape_is_refused_without_being_repeated(
    subscription: str,
) -> None:
    with pytest.raises(CollectionError) as caught:
        AzureFoundryCollector(subscription, GROUP)
    assert str(caught.value) == "a subscription id must be a GUID"


@pytest.mark.parametrize("group", ["", "a/b", "g?x=1", "x" * 91])
def test_a_resource_group_of_another_shape_is_refused(group: str) -> None:
    with pytest.raises(CollectionError, match="resource group"):
        AzureFoundryCollector(SUBSCRIPTION, group)


@pytest.mark.parametrize("account", ["", "-lead", "has space", "a/b"])
def test_an_account_of_another_shape_is_refused(account: str) -> None:
    with pytest.raises(CollectionError, match="account"):
        AzureFoundryCollector(SUBSCRIPTION, GROUP, [account])


def test_missing_azure_identity_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    real = builtins.__import__

    def refuse(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("azure"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    with pytest.raises(CollectionError) as caught:
        AzureFoundryCollector(SUBSCRIPTION, GROUP, collected_at=WHEN).collect()
    assert str(caught.value) == INSTALL_HINT


def test_the_command_exits_with_2_when_the_subscription_is_malformed() -> None:
    result = CliRunner().invoke(
        app, ["collect", "azure", "--subscription", "NOT VALID", "--resource-group", GROUP]
    )
    assert result.exit_code == 2
    assert "NOT VALID" not in result.output


# Section 9 of the specification: the tools of a prompt agent definition.


def test_the_tools_of_a_prompt_agent_become_tools_it_can_invoke() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    found = nodes(snapshot)
    gaps = reasons(snapshot)
    invoked = {
        target for source, target in edges(snapshot, EdgeKind.CAN_INVOKE) if source == PROMPT
    }
    assert invoked == {
        f"{TOOL}{slot}"
        for slot in (
            "lookup_order",
            "weather",
            "code_interpreter",
            "github/search_issues",
            "github/create_issue",
        )
    }
    function = found[f"{TOOL}lookup_order"]
    assert isinstance(function, Tool)
    assert (function.origin, function.effect) == (ToolOrigin.APPLICATION, None)
    assert gaps[f"{TOOL}lookup_order.identity"] == APPLICATION_RUNS_CALLS
    assert gaps[f"{TOOL}lookup_order.effect"] == TOOL_EFFECT
    weather = found[f"{TOOL}weather"]
    assert isinstance(weather, Tool) and weather.caller_authentication is False
    assert gaps[f"{TOOL}weather.origin"] == API_ORIGIN
    code = found[f"{TOOL}code_interpreter"]
    assert isinstance(code, Tool)
    assert (code.origin, code.effect) == (ToolOrigin.PLATFORM, ToolEffect.CODE_EXECUTION)
    assert f"{TOOL}code_interpreter.effect" not in gaps
    for tool in invoked:
        for field in ("reads", "writes", "sends_to"):
            assert gaps[f"{tool}.{field}"] == NOT_STATED
    # The definition lists every tool, knowledge source and memory, so none of them is a gap.
    for field in ("tools", "knowledge", "delegates_to", "reads_memory", "writes_memory"):
        assert f"{PROMPT}.{field}" not in gaps


def test_tool_types_that_are_not_mapped_and_a2a_calls_are_gaps() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    gaps = reasons(snapshot)
    assert "tools of type image_generation are not mapped" in gaps[f"{STRAY}.tools"]
    assert (
        gaps[f"{STRAY}.knowledge"] == "knowledge of type sharepoint_grounding_preview is not mapped"
    )
    assert gaps[f"{STRAY}.delegates_to"] == A2A


@pytest.mark.parametrize(
    ("definition", "field", "reason"),
    [
        ({"kind": "workflow", "workflow": "CANARY-7b1e"}, "tools", WORKFLOW),
        ({"kind": "voice", "model": "mini"}, "reads_memory", OTHER_KIND),
        ({"kind": "prompt", "model": "mini", "tools": "CANARY-7b1e"}, "knowledge", UNREADABLE),
        ({"kind": "prompt", "model": "mini", "skills": [{"name": "triage"}]}, "tools", SKILLS),
        (
            {"kind": "prompt", "model": "mini", "harness": {"type": "github_copilot_preview"}},
            "tools",
            HARNESS,
        ),
    ],
)
def test_a_definition_that_does_not_list_everything_is_a_gap(
    definition: dict[str, Any], field: str, reason: str
) -> None:
    assert read_definition(definition, 500).gaps[field] == {reason}


def test_two_tools_with_one_name_keep_the_first_and_give_a_gap() -> None:
    definition = read_definition(
        {
            "kind": "prompt",
            "model": "mini",
            "tools": [
                {"type": "function", "name": "lookup_order"},
                {"type": "custom", "name": "lookup_order"},
            ],
        },
        500,
    )
    assert [(tool.slot, tool.origin) for tool in definition.tools] == [
        ("lookup_order", ToolOrigin.APPLICATION)
    ]
    assert definition.gaps["tools"] == {TWICE}


def test_more_tools_than_the_limit_give_a_gap() -> None:
    tools = [{"type": "function", "name": name} for name in ("first", "second", "third")]
    definition = read_definition({"kind": "prompt", "model": "mini", "tools": tools}, 2)
    assert [tool.slot for tool in definition.tools] == ["first", "second"]
    assert definition.gaps["tools"] == {"more than 2 tools; the rest was not collected"}


# Section 10 of the specification: MCP servers and the approval of their tools.


def test_mcp_tools_come_from_their_server_with_the_approval_the_definition_sets() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    found = nodes(snapshot)
    gaps = reasons(snapshot)
    server = "mcp/fleet-foundry/support/prompt-agent/github"
    github = found[server]
    assert isinstance(github, McpServer) and github.transport is McpTransport.REMOTE
    assert edges(snapshot, EdgeKind.PROVIDES) == {
        (server, f"{TOOL}github/search_issues"),
        (server, f"{TOOL}github/create_issue"),
    }
    approvals = {
        edge.target: edge.approval
        for edge in snapshot.edges
        if edge.kind is EdgeKind.CAN_INVOKE and edge.source == PROMPT
    }
    assert approvals[f"{TOOL}github/search_issues"] is Approval.NONE
    assert approvals[f"{TOOL}github/create_issue"] is Approval.HUMAN
    assert gaps[f"{TOOL}github/create_issue.origin"] == SERVER_ORIGIN
    assert gaps[f"{TOOL}github/create_issue.identity"] == SERVER_RUNS_CALLS


def test_an_mcp_server_without_a_list_of_tools_is_a_gap_of_the_agent_and_the_server() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    gaps = reasons(snapshot)
    server = "mcp/fleet-foundry/support/unknown-model-agent/docs"
    assert isinstance(nodes(snapshot)[server], McpServer)
    assert f"{server}.provides" in gaps
    assert SERVER_TOOLS in gaps[f"{STRAY}.tools"]
    assert not any(
        target.startswith("tool/fleet-foundry/support/unknown-model-agent/")
        for _, target in edges(snapshot, EdgeKind.CAN_INVOKE)
    )


@pytest.mark.parametrize(
    ("setting", "expected"),
    [
        (None, Approval.HUMAN),
        ("always", Approval.HUMAN),
        ("never", Approval.NONE),
        ({"never": {"tool_names": ["search_issues"]}}, Approval.NONE),
        ({"never": {"tool_names": ["create_issue"]}}, Approval.HUMAN),
        ({"always": {"tool_names": ["search_issues"]}}, Approval.HUMAN),
        ({"never": {"read_only": True}}, None),
    ],
)
def test_the_approval_of_an_mcp_tool_follows_require_approval(
    setting: object, expected: Approval | None
) -> None:
    assert approval_of(setting, "search_issues") is expected


# Sections 9 and 11: knowledge, web search and memory.


def test_search_indexes_and_vector_stores_become_knowledge_the_agent_retrieves_from() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    found = nodes(snapshot)
    gaps = reasons(snapshot)
    indexes = {
        "index/fleet-foundry/support/search-main/handbook": "handbook",
        "index/fleet-foundry/support/vs_policies": "vs_policies",
    }
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == {(PROMPT, index) for index in indexes}
    for index, name in indexes.items():
        assert isinstance(found[index], KnowledgeSource) and found[index].name == name
        assert gaps[f"{index}.content"] == INDEX_CONTENT


def test_web_search_makes_the_agent_ingest_untrusted_results() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    web = nodes(snapshot)["input/web-search"]
    assert isinstance(web, ExternalInput) and web.trust is Trust.UNTRUSTED
    assert edges(snapshot, EdgeKind.INGESTS) == {(STRAY, "input/web-search")}


def test_a_memory_tool_reads_and_writes_its_store_with_the_scope_it_names() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    found = nodes(snapshot)
    user = "memory/fleet-foundry/support/support-memory"
    shared = "memory/fleet-foundry/support/team-notes"
    for kind in (EdgeKind.READS_MEMORY, EdgeKind.WRITES_MEMORY):
        assert edges(snapshot, kind) == {(PROMPT, user), (STRAY, shared)}
    per_user, team = found[user], found[shared]
    assert isinstance(per_user, AgentMemory) and per_user.scope is MemoryScope.USER
    assert isinstance(team, AgentMemory) and team.scope is MemoryScope.SHARED


@pytest.mark.parametrize(
    ("scopes", "reason"),
    [(["{{$userId}}", "fleet-support"], SCOPES_DIFFER), (["{{$tenantId}}"], UNKNOWN_SCOPE)],
)
def test_a_memory_store_without_one_known_scope_is_a_gap(scopes: list[str], reason: str) -> None:
    agents = [
        {
            "name": f"agent-{number}",
            "versions": {
                "latest": {
                    "definition": {
                        "kind": "prompt",
                        "model": "mini",
                        "tools": [
                            {
                                "type": "memory_search_preview",
                                "memory_store_name": "support-memory",
                                "scope": scope,
                            }
                        ],
                    }
                }
            },
        }
        for number, scope in enumerate(scopes)
    ]
    snapshot, _ = collect(
        {
            "projects": {"value": [fixture("projects")["value"][0]]},
            "agents": {"data": agents, "has_more": False},
        },
        accounts=("fleet-foundry",),
    )
    memory = nodes(snapshot)["memory/fleet-foundry/support/support-memory"]
    assert isinstance(memory, AgentMemory) and memory.scope is None
    assert reasons(snapshot)[f"{memory.id}.scope"] == reason


# Section 12: content filter policies.


def test_a_deployment_blocks_prompt_attacks_only_when_its_policy_blocks_both_filters() -> None:
    snapshot, _ = collect(accounts=("fleet-foundry",))
    found = nodes(snapshot)
    gaps = reasons(snapshot)
    shielded = found["model/fleet-foundry/gpt4o-main"]
    default = found["model/fleet-foundry/mini"]
    assert isinstance(shielded, ModelDeployment) and shielded.prompt_attack_filter is True
    assert "model/fleet-foundry/gpt4o-main.prompt_attack_filter" not in gaps
    # The fixture's Microsoft.DefaultV2 states the Jailbreak filter and no indirect attack filter.
    assert isinstance(default, ModelDeployment) and default.prompt_attack_filter is None
    assert gaps["model/fleet-foundry/mini.prompt_attack_filter"] == PARTIAL_POLICY


@pytest.mark.parametrize(
    ("policy", "expected", "reason"),
    [
        ("annotate-only", False, None),
        (None, None, NO_POLICY),
        ("deleted-policy", None, UNLISTED_POLICY),
    ],
)
def test_the_policy_a_deployment_names_decides_its_prompt_attack_filter(
    policy: str | None, expected: bool | None, reason: str | None
) -> None:
    properties: dict[str, Any] = {"model": {"format": "OpenAI", "name": "gpt-4o"}}
    if policy is not None:
        properties["raiPolicyName"] = policy
    deployments = {"value": [{"name": "gpt4o-main", "properties": properties}]}
    snapshot, _ = collect({"deployments": deployments}, accounts=("open-foundry",))
    model = nodes(snapshot)["model/open-foundry/gpt4o-main"]
    assert isinstance(model, ModelDeployment) and model.prompt_attack_filter is expected
    assert reasons(snapshot).get("model/open-foundry/gpt4o-main.prompt_attack_filter") == reason


def test_policies_that_cannot_be_read_leave_the_filter_unknown_and_the_run_going() -> None:
    denied = ApiError(403, "AuthorizationFailed")
    snapshot, _ = collect({"raiPolicies": denied}, accounts=("open-foundry",))
    gaps = reasons(snapshot)
    model = nodes(snapshot)["model/open-foundry/gpt4o-main"]
    assert isinstance(model, ModelDeployment) and model.prompt_attack_filter is None
    assert gaps["model/open-foundry/gpt4o-main.prompt_attack_filter"] == FILTERS_UNREAD
    assert (
        gaps["azure/open-foundry/raiPolicies"] == "raiPolicies.list failed: 403 AuthorizationFailed"
    )


def test_an_agent_policy_that_does_not_block_makes_its_deployment_unfiltered() -> None:
    snapshot = one_agent(
        {
            "kind": "prompt",
            "model": "gpt4o-main",
            "rai_config": {"rai_policy_name": "annotate-only"},
        }
    )
    model = nodes(snapshot)["model/fleet-foundry/gpt4o-main"]
    assert isinstance(model, ModelDeployment) and model.prompt_attack_filter is False


# Section 13: role assignments of the identities that agents run as.


def test_role_assignments_give_access_on_the_deployments_they_reach() -> None:
    snapshot, _ = collect()
    project = f"identity/{PROJECT_PRINCIPAL}"
    hosted = f"identity/{HOSTED_PRINCIPAL}"
    access = {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }
    # Foundry User on the resource group, through a group, reaches every deployment with write.
    everywhere = {
        f"model/{account}/{name}"
        for account in ("fleet-foundry", "open-foundry", "unstated-foundry")
        for name in ("gpt4o-main", "mini")
    }
    assert {target: level for (source, target), level in access.items() if source == project} == (
        dict.fromkeys(everywhere, AccessLevel.WRITE)
    )
    assert {target: level for (source, target), level in access.items() if source == hosted} == {
        "model/fleet-foundry/gpt4o-main": AccessLevel.READ,
        "model/open-foundry/gpt4o-main": None,
        "model/open-foundry/mini": None,
    }
    gaps = reasons(snapshot)
    assert gaps[f"{hosted}.roles"] == OTHER_ROLE
    # The role on a storage account reaches no node, so it is neither an edge nor a gap.
    assert f"{project}.roles" not in gaps


def test_role_assignments_that_cannot_be_read_are_a_gap_of_the_identity() -> None:
    denied = ApiError(403, "AuthorizationFailed")
    snapshot = one_agent({"kind": "prompt", "model": "mini"}, {"roleAssignments": denied})
    assert edges(snapshot, EdgeKind.HAS_ROLE_ON) == set()
    assert reasons(snapshot)[f"identity/{PROJECT_PRINCIPAL}.roles"] == (
        "roleAssignments.list failed: 403 AuthorizationFailed"
    )


@pytest.mark.parametrize(
    ("scope", "condition", "reached", "reason"),
    [
        (f"{BASE}/fleet-foundry/projects/support", None, set[str](), PART_OF_ACCOUNT),
        # An Owner whose condition limits the roles it may assign, as Microsoft's guide on
        # delegating role assignments with conditions shows.
        (
            f"{BASE}/fleet-foundry",
            "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR "
            "(@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] "
            "ForAnyOfAnyValues:GuidEquals {5e0bd9bd-7b93-4f28-af87-19fc36ad61bd}))",
            {"model/fleet-foundry/gpt4o-main", "model/fleet-foundry/mini"},
            CONDITION,
        ),
    ],
)
def test_a_role_the_table_cannot_place_is_a_gap_and_never_a_known_access(
    scope: str, condition: str | None, reached: set[str], reason: str
) -> None:
    assignment = {
        "properties": {
            "roleDefinitionId": (
                f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/"
                "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
            ),
            "principalId": PROJECT_PRINCIPAL,
            "scope": scope,
            "condition": condition,
        }
    }
    snapshot = one_agent(
        {"kind": "prompt", "model": "mini"}, {"roleAssignments": {"value": [assignment]}}
    )
    identity = f"identity/{PROJECT_PRINCIPAL}"
    assert {
        (edge.target, edge.access) for edge in snapshot.edges if edge.kind is EdgeKind.HAS_ROLE_ON
    } == {(target, None) for target in reached}
    assert reasons(snapshot)[f"{identity}.roles"] == reason


def test_an_unknown_role_beside_a_known_one_leaves_the_access_unknown() -> None:
    definitions = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions"
    assignments = [
        {
            "properties": {
                "roleDefinitionId": f"{definitions}/{role}",
                "principalId": PROJECT_PRINCIPAL,
                "scope": f"{BASE}/fleet-foundry",
            }
        }
        # Cognitive Services OpenAI User, then a custom role whose permissions are not read.
        for role in ("5e0bd9bd-7b93-4f28-af87-19fc36ad61bd", "99999999-0000-0000-0000-000000000009")
    ]
    snapshot = one_agent(
        {"kind": "prompt", "model": "mini"}, {"roleAssignments": {"value": assignments}}
    )
    assert {
        (edge.target, edge.access) for edge in snapshot.edges if edge.kind is EdgeKind.HAS_ROLE_ON
    } == {("model/fleet-foundry/gpt4o-main", None), ("model/fleet-foundry/mini", None)}
    assert reasons(snapshot)[f"identity/{PROJECT_PRINCIPAL}.roles"] == OTHER_ROLE


# Sections 14 to 17: network exposure, request logging and threat protection of deployments.

DEPLOYMENTS = ("gpt4o-main", "mini")


def deployment_values(snapshot: Snapshot, account: str, name: str) -> tuple[object, ...]:
    model = nodes(snapshot)[f"model/{account}/{name}"]
    assert isinstance(model, ModelDeployment)
    return model.network_exposure, model.request_logging, model.threat_protection


_NO_PROPERTIES = object()
_KEY_STATUS = {True: Status.FAIL, False: Status.PASS, None: Status.UNKNOWN}


@pytest.mark.parametrize(
    ("properties", "expected", "reason"),
    [
        ({"disableLocalAuth": True}, False, None),
        ({"disableLocalAuth": False}, True, None),
        # A live account that never set it returned no value.
        ({"publicNetworkAccess": "Enabled"}, True, None),
        ({"disableLocalAuth": None}, True, None),
        ({"disableLocalAuth": CANARY}, None, ODD_LOCAL_AUTH),
        ({"disableLocalAuth": 1}, None, ODD_LOCAL_AUTH),
        (_NO_PROPERTIES, None, PROPERTIES_UNSTATED),
        (CANARY, None, PROPERTIES_UNSTATED),
    ],
)
def test_key_access_is_on_unless_the_account_disables_local_auth(
    properties: object, expected: bool | None, reason: str | None
) -> None:
    account: dict[str, Any] = {"name": "fleet-foundry", "kind": "AIServices"}
    if properties is not _NO_PROPERTIES:
        account["properties"] = properties
    snapshot, _ = collect({"accounts": {"value": [account]}})
    gaps = reasons(snapshot)
    statuses = {
        finding.resource_id: finding.status
        for finding in analyze(snapshot).findings
        if finding.rule_id == "shared_key_access_enabled"
    }
    for name in DEPLOYMENTS:
        model = nodes(snapshot)[f"model/fleet-foundry/{name}"]
        assert isinstance(model, ModelDeployment)
        assert model.key_access_enabled is expected
        assert gaps.get(f"{model.id}.key_access_enabled") == reason
        assert statuses[model.id] is _KEY_STATUS[expected]
    assert CANARY not in snapshot.model_dump_json()


def test_account_settings_give_each_deployment_its_exposure_logging_and_protection() -> None:
    snapshot, _ = collect()
    gaps = reasons(snapshot)
    for name in DEPLOYMENTS:
        # Deny with one address range and one subnet; RequestResponse to a workspace; Enabled.
        assert deployment_values(snapshot, "fleet-foundry", name) == (
            NetworkExposure.RESTRICTED,
            True,
            True,
        )
        # Enabled with the default action Allow.
        assert deployment_values(snapshot, "open-foundry", name)[0] is NetworkExposure.PUBLIC
        # The account states no public network access.
        assert deployment_values(snapshot, "unstated-foundry", name)[0] is None
        assert gaps[f"model/unstated-foundry/{name}.network_exposure"] == NETWORK_UNSTATED
        for field in ("network_exposure", "request_logging", "threat_protection"):
            assert f"model/fleet-foundry/{name}.{field}" not in gaps
    assert "203.0.113.0/24" not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("properties", "expected", "reason"),
    [
        (
            {"publicNetworkAccess": "Disabled", "networkAcls": {"defaultAction": "Allow"}},
            NetworkExposure.PRIVATE,
            None,
        ),
        ({"publicNetworkAccess": "Enabled"}, NetworkExposure.PUBLIC, None),
        (
            {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"}},
            NetworkExposure.PUBLIC,
            None,
        ),
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Deny", "ipRules": [{"value": "198.51.100.7"}]},
            },
            NetworkExposure.RESTRICTED,
            None,
        ),
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {
                    "defaultAction": "Deny",
                    "virtualNetworkRules": [
                        {"id": f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/x/subnets/a"}
                    ],
                },
            },
            NetworkExposure.RESTRICTED,
            None,
        ),
        # Only private endpoints and trusted Azure services get through.
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {
                    "defaultAction": "Deny",
                    "bypass": "AzureServices",
                    "ipRules": [],
                    "virtualNetworkRules": [],
                },
            },
            NetworkExposure.PRIVATE,
            None,
        ),
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {
                    "defaultAction": "Deny",
                    "ipRules": [{"value": "not an address"}, {"value": "0.0.0.0/0"}],
                },
            },
            NetworkExposure.PUBLIC,
            None,
        ),
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Deny", "ipRules": [{"value": "not an address"}]},
            },
            None,
            ODD_RULE,
        ),
        (
            {
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Deny", "ipRules": {}},
            },
            None,
            ODD_RULE,
        ),
        (
            {"publicNetworkAccess": "Enabled", "networkAcls": {"bypass": "None"}},
            None,
            NO_DEFAULT_ACTION,
        ),
        ({}, None, NETWORK_UNSTATED),
        ({"publicNetworkAccess": "SecuredByPerimeter"}, None, NETWORK_UNSTATED),
    ],
)
def test_public_access_and_network_rules_decide_the_exposure(
    properties: dict[str, Any], expected: NetworkExposure | None, reason: str | None
) -> None:
    assert network_exposure(properties) == (expected, reason)


def _setting(logs: list[dict[str, Any]], **destination: str) -> dict[str, Any]:
    return {"name": "to-logs", "properties": {"logs": logs, **destination}}


WORKSPACE = (
    f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
    "/providers/Microsoft.OperationalInsights/workspaces/logs"
)
REQUESTS = {"category": "RequestResponse", "enabled": True}
AUDIT_GROUP = {"categoryGroup": "audit", "enabled": True}


@pytest.mark.parametrize(
    ("settings", "expected", "reason"),
    [
        ([_setting([REQUESTS], workspaceId=WORKSPACE)], True, None),
        (
            [_setting([{"categoryGroup": "allLogs", "enabled": True}], storageAccountId=WORKSPACE)],
            True,
            None,
        ),
        (
            [
                _setting([AUDIT_GROUP], workspaceId=WORKSPACE),
                _setting([REQUESTS], workspaceId=WORKSPACE),
            ],
            True,
            None,
        ),
        ([], False, None),
        ([_setting([{"category": "Audit", "enabled": True}], workspaceId=WORKSPACE)], False, None),
        ([_setting([{**REQUESTS, "enabled": False}], workspaceId=WORKSPACE)], False, None),
        ([_setting([AUDIT_GROUP], workspaceId=WORKSPACE)], None, OTHER_GROUP),
        ([_setting([REQUESTS], serviceBusRuleId=WORKSPACE)], None, NO_DESTINATION),
        ([_setting([REQUESTS], workspaceId="")], None, NO_DESTINATION),
        (
            [{"properties": {"logs": "RequestResponse", "workspaceId": WORKSPACE}}],
            None,
            ODD_SETTING,
        ),
        ([_setting([{"category": "RequestResponse"}], workspaceId=WORKSPACE)], None, ODD_SETTING),
        (None, None, DIAGNOSTICS_UNREAD),
    ],
)
def test_diagnostic_settings_decide_request_logging(
    settings: list[dict[str, Any]] | None, expected: bool | None, reason: str | None
) -> None:
    assert request_logging(settings) == (expected, reason)


def _defender(*states: str) -> list[dict[str, Any]]:
    return [{"name": "Default", "properties": {"state": state}} for state in states]


@pytest.mark.parametrize(
    ("settings", "expected", "reason"),
    [
        (_defender("Enabled"), True, None),
        (_defender("Disabled"), False, None),
        ([], None, DEFENDER_UNSTATED),
        (_defender("Enabled", "Disabled"), None, DEFENDER_UNCLEAR),
        ([{"name": "Default", "properties": dict[str, Any]()}], None, DEFENDER_UNCLEAR),
        (None, None, DEFENDER_UNREAD),
    ],
)
def test_defender_for_ai_settings_decide_threat_protection(
    settings: list[dict[str, Any]] | None, expected: bool | None, reason: str | None
) -> None:
    assert defender_state(settings) == (expected, reason)


def test_defender_for_ai_protects_only_azure_openai_deployments_for_certain() -> None:
    phi = {
        "name": "phi",
        "properties": {"model": {"format": "Microsoft", "name": "Phi-4", "version": "7"}},
    }
    deployments = {"value": [*fixture("deployments")["value"][:1], phi]}
    snapshot, _ = collect({"deployments": deployments}, accounts=("fleet-foundry",))
    assert deployment_values(snapshot, "fleet-foundry", "gpt4o-main")[2] is True
    assert deployment_values(snapshot, "fleet-foundry", "phi")[2] is None
    assert reasons(snapshot)["model/fleet-foundry/phi.threat_protection"] == DEFENDER_MODEL


def test_a_disabled_defender_setting_leaves_every_deployment_unprotected() -> None:
    snapshot, _ = collect(
        {"defenderForAISettings": {"value": _defender("Disabled")}}, accounts=("fleet-foundry",)
    )
    assert [deployment_values(snapshot, "fleet-foundry", name)[2] for name in DEPLOYMENTS] == [
        False,
        False,
    ]


@pytest.mark.parametrize(
    ("kind", "field", "reason"),
    [
        ("diagnosticSettings", "request_logging", DIAGNOSTICS_UNREAD),
        ("defenderForAISettings", "threat_protection", DEFENDER_UNREAD),
    ],
)
def test_settings_that_cannot_be_read_leave_the_value_unknown_and_the_run_going(
    kind: str, field: str, reason: str
) -> None:
    denied = ApiError(403, "AuthorizationFailed")
    snapshot, _ = collect({kind: denied}, accounts=("fleet-foundry",))
    gaps = reasons(snapshot)
    assert gaps[f"azure/fleet-foundry/{kind}"] == f"{kind}.list failed: 403 AuthorizationFailed"
    for name in DEPLOYMENTS:
        model = nodes(snapshot)[f"model/fleet-foundry/{name}"]
        assert getattr(model, field) is None
        assert gaps[f"model/fleet-foundry/{name}.{field}"] == reason
    assert any(isinstance(node, Agent) for node in snapshot.nodes)


def test_an_account_without_deployments_reads_no_settings() -> None:
    _, transport = collect({"deployments": {"value": []}}, accounts=("open-foundry",))
    account = f"{BASE}/open-foundry/"
    assert [path.rsplit("/", 1)[-1] for _, path, _ in transport.requests if account in path] == [
        "deployments",
        "raiPolicies",
        "projects",
    ]
