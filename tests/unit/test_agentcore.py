"""AgentCore runtimes, gateways and targets, against botocore's service model.

Intent: docs/specs/agentcore-collector.md. No test calls AWS; Stubber rejects a request or a
response that does not match the model of bedrock-agentcore-control.
"""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
import yaml
from botocore.exceptions import EndpointConnectionError  # pyright: ignore[reportMissingTypeStubs]
from test_bedrock_account import (
    ACCOUNT,
    CANARY,
    COVERING,
    KB_ARN,
    MODEL_ARN,
    REGION,
    TRAIL_ARN,
    WHEN,
    Account,
    agent_logging,
    deny_describe,
    foreign_trail,
    helper_account,
    lambda_arn,
    least_privilege,
    no_trail,
    role,
    roles_of,
    trail,
    with_trail,
)

from wardscape.collectors.bedrock import (
    GATEWAY_CALLERS,
    GATEWAY_CALLS,
    OTHER_ACCOUNT_TARGET,
    POLICY_ENGINE_UNKNOWN,
    RUNTIME_GUARDRAIL,
    RUNTIME_KNOWLEDGE,
    RUNTIME_MEMORY,
    RUNTIME_TOOLS,
    TARGET_EFFECT,
    UNKNOWN_TARGET_TYPE,
)
from wardscape.collectors.bedrock_account import (
    EVENT_DATA_STORE,
    MAY_EXCLUDE,
    OTHER_TRAIL_ACCOUNT,
    OVER_LIMIT,
    RUNTIME_TOOL_CALLS,
)
from wardscape.collectors.iam import Reason
from wardscape.collectors.manifest import ManifestCollector
from wardscape.collectors.supplement import supplement
from wardscape.engine import analyze
from wardscape.model.edges import EdgeKind
from wardscape.model.finding import Status
from wardscape.model.nodes import (
    AccessLevel,
    Approval,
    Identity,
    ModelDeployment,
    Tool,
    ToolOrigin,
)
from wardscape.model.snapshot import Snapshot

GATEWAY_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:gateway/crm-gw"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/support_agent-AbC123"
PROVIDER = (
    f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:token-vault/default/oauth2credentialprovider"
)
AUTHORIZER = {
    "customJWTAuthorizer": {
        "discoveryUrl": f"https://{CANARY}.example.com/.well-known/openid-configuration",
        "allowedAudience": [CANARY],
        "allowedClients": [CANARY],
        "allowedScopes": [CANARY],
    }
}


def answer(
    account: Account,
    deny: str | None,
    method: str,
    response: dict[str, Any],
    params: dict[str, Any],
) -> bool:
    """Queue a response, or AccessDenied with the canary as its message. True if it was denied."""
    if method == deny:
        account.agentcore.add_client_error(
            method, service_error_code="AccessDeniedException", service_message=CANARY
        )
        return True
    account.agentcore.add_response(method, response, params)
    return False


def runtime(
    account: Account, *runtimes: tuple[str, dict[str, Any]], deny: str | None = None
) -> None:
    """Queue ListAgentRuntimes and a GetAgentRuntime for each runtime.

    The Bedrock lists are queued empty unless the test queued knowledge bases before.
    """
    summaries = [
        {
            "agentRuntimeArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{name}",
            "agentRuntimeId": name,
            "agentRuntimeVersion": "1",
            "agentRuntimeName": name.split("-")[0],
            "description": CANARY,
            "lastUpdatedAt": WHEN,
            "status": "READY",
        }
        for name, _ in runtimes
    ]
    account.has_agentcore = True
    account.runtimes_queued = True
    if not account.bases_queued:
        account.knowledge_bases()
        account.agents()
    if answer(account, deny, "list_agent_runtimes", {"agentRuntimes": summaries}, {}):
        return
    for name, fields in runtimes:
        detail = {
            "agentRuntimeArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{name}",
            "agentRuntimeName": name.split("-")[0],
            "agentRuntimeId": name,
            "agentRuntimeVersion": "1",
            "createdAt": WHEN,
            "lastUpdatedAt": WHEN,
            "roleArn": role("RuntimeRole"),
            "status": "READY",
            "lifecycleConfiguration": {},
            "description": CANARY,
            "environmentVariables": {"API_TOKEN": CANARY},
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": CANARY}},
            "networkConfiguration": {
                "networkMode": "VPC",
                "networkModeConfig": {"securityGroups": [CANARY], "subnets": [CANARY]},
            },
            "workloadIdentityDetails": {"workloadIdentityArn": f"arn:{CANARY}"},
            **fields,
        }
        if not answer(account, deny, "get_agent_runtime", detail, {"agentRuntimeId": name}):
            account.has_runtime = True


def target(
    name: str,
    configuration: dict[str, Any],
    providers: list[dict[str, Any]] | None = None,
    target_type: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A target as the list shows it and as the get call returns it."""
    summary: dict[str, Any] = {
        "targetId": f"id-{name}",
        "name": name,
        "status": "READY",
        "description": CANARY,
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "authorizationData": {"oauth2": {"authorizationUrl": CANARY, "userId": CANARY}},
    }
    if target_type:
        summary["targetType"] = target_type
    detail = {
        "gatewayArn": GATEWAY_ARN,
        "targetId": f"id-{name}",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "status": "READY",
        "name": name,
        "description": CANARY,
        "targetConfiguration": configuration,
        "authorizationData": {"oauth2": {"authorizationUrl": CANARY, "userId": CANARY}},
        # The model requires one provider; passing the caller's token names no identity.
        "credentialProviderConfigurations": providers
        or [{"credentialProviderType": "JWT_PASSTHROUGH"}],
    }
    return summary, detail


def gateway(
    account: Account,
    gateway_id: str,
    targets: list[tuple[dict[str, Any], dict[str, Any]]],
    authorizer: str = "CUSTOM_JWT",
    engine: str | None = None,
    deny: str | None = None,
    read: int | None = None,
) -> None:
    """Queue ListGateways, GetGateway and the target calls of one gateway, after runtime().

    `read` limits how many targets have their details queued, for a run that stops at the limit.
    """
    summary = {
        "gatewayId": gateway_id,
        "name": gateway_id,
        "status": "READY",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "authorizerType": authorizer,
        "description": CANARY,
    }
    detail: dict[str, Any] = {
        "gatewayArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:gateway/{gateway_id}",
        "gatewayId": gateway_id,
        "gatewayUrl": f"https://{CANARY}.gateway.example.com/mcp",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "status": "READY",
        "name": gateway_id,
        "description": CANARY,
        "roleArn": role("GatewayRole"),
        "authorizerType": authorizer,
        "authorizerConfiguration": AUTHORIZER,
        "protocolConfiguration": {"mcp": {"instructions": CANARY}},
        "kmsKeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{CANARY}",
        "webAclArn": f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/{CANARY}/id",
        "interceptorConfigurations": [
            {
                "interceptor": {"lambda": {"arn": lambda_arn(CANARY)}},
                "interceptionPoints": ["REQUEST"],
            }
        ],
    }
    if engine:
        detail["policyEngineConfiguration"] = {
            "arn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:policy-engine/{CANARY}",
            "mode": engine,
        }
    account.gateways_queued = True
    if answer(account, deny, "list_gateways", {"items": [summary]}, {}):
        return
    if answer(account, deny, "get_gateway", detail, {"gatewayIdentifier": gateway_id}):
        return
    listed = {"items": [item for item, _ in targets]}
    if answer(account, deny, "list_gateway_targets", listed, {"gatewayIdentifier": gateway_id}):
        return
    account.has_gateway = bool(targets)
    for item, target_detail in targets[:read]:
        params = {"gatewayIdentifier": gateway_id, "targetId": item["targetId"]}
        answer(account, deny, "get_gateway_target", target_detail, params)


def tool(snapshot: Snapshot, tool_id: str) -> Tool:
    node = next(item for item in snapshot.nodes if item.id == tool_id)
    assert isinstance(node, Tool)
    return node


def gaps(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in snapshot.edges if edge.kind is kind}


GW = f"tool/{REGION}/crm-gw"
OPEN_API = {"mcp": {"openApiSchema": {"inlinePayload": CANARY}}}
SMITHY = {"mcp": {"smithyModel": {"inlinePayload": CANARY}}}
API_GATEWAY = {
    "mcp": {
        "apiGateway": {
            "restApiId": "abc123",
            "stage": "prod",
            "apiGatewayToolConfiguration": {
                "toolFilters": [{"filterPath": f"/{CANARY}", "methods": ["GET"]}]
            },
        }
    }
}
CONNECTOR = {"mcp": {"connector": {"source": {"connectorId": CANARY}, "enabled": [CANARY]}}}
MCP_SERVER = {"mcp": {"mcpServer": {"endpoint": f"https://{CANARY}.example.com/mcp"}}}
PASSTHROUGH = {
    "http": {
        "passthrough": {"endpoint": f"https://{CANARY}.example.com/a2a", "protocolType": "A2A"}
    }
}
HTTP_CONNECTOR = {"http": {"connector": {"source": {"connectorId": CANARY}}}}
INFERENCE = {"inference": {"provider": {"endpoint": f"https://{CANARY}.example.com"}}}


def lambda_target(arn: str) -> dict[str, Any]:
    return {
        "mcp": {
            "lambda": {
                "lambdaArn": arn,
                "toolSchema": {
                    "inlinePayload": [
                        {
                            "name": "lookup",
                            "description": CANARY,
                            "inputSchema": {"type": "object", "description": CANARY},
                        }
                    ]
                },
            }
        }
    }


def runtime_target(arn: str) -> dict[str, Any]:
    return {"http": {"agentcoreRuntime": {"arn": arn, "qualifier": CANARY}}}


# Runtimes


def test_runtime_becomes_an_agent_that_runs_as_its_role() -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {"authorizerConfiguration": AUTHORIZER}))
    snapshot = account.collect()
    agent_id = f"agent/{REGION}/support_agent-AbC123"
    assert edges(snapshot, EdgeKind.RUNS_AS) == {(agent_id, "identity/RuntimeRole")}
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == set()
    identity = next(node for node in snapshot.nodes if node.id == "identity/RuntimeRole")
    assert isinstance(identity, Identity)
    reasons = gaps(snapshot)
    assert reasons[f"{agent_id}.users"] == (
        "callers present JWT credentials; who holds access is not stated"
    )
    assert reasons[f"{agent_id}.tools"] == RUNTIME_TOOLS
    assert reasons[f"{agent_id}.knowledge"] == RUNTIME_KNOWLEDGE
    assert f"{agent_id}.models" in reasons
    # The code of a runtime chooses its guardrails, so the filter is unknown, not absent.
    model = next(
        node for node in snapshot.nodes if node.id == f"model/{REGION}/support_agent-AbC123"
    )
    assert isinstance(model, ModelDeployment) and model.prompt_attack_filter is None
    assert reasons[f"{agent_id}.guardrail"] == RUNTIME_GUARDRAIL
    assert f"{agent_id}.delegates_to" in reasons
    # The code may use AgentCore Memory, so what the runtime keeps is unknown, not nothing.
    assert reasons[f"{agent_id}.reads_memory"] == RUNTIME_MEMORY
    assert reasons[f"{agent_id}.writes_memory"] == RUNTIME_MEMORY
    filter_result = next(
        finding
        for finding in analyze(snapshot).findings
        if finding.rule_id == "model_without_prompt_attack_filter"
    )
    assert filter_result.status is Status.UNKNOWN


def test_runtime_without_a_jwt_authorizer_is_called_with_iam_credentials() -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    reason = gaps(account.collect())[f"agent/{REGION}/support_agent-AbC123.users"]
    assert reason == "callers present IAM credentials; who holds access is not stated"


# Targets


@pytest.mark.parametrize(
    ("configuration", "origin", "origin_gap"),
    [
        (lambda_target(lambda_arn("lookup")), ToolOrigin.APPLICATION, None),
        (API_GATEWAY, ToolOrigin.APPLICATION, None),
        (runtime_target(RUNTIME_ARN), ToolOrigin.APPLICATION, None),
        (
            runtime_target(RUNTIME_ARN.replace(ACCOUNT, "999999999999")),
            None,
            OTHER_ACCOUNT_TARGET,
        ),
        (MCP_SERVER, ToolOrigin.THIRD_PARTY, None),
        (PASSTHROUGH, ToolOrigin.THIRD_PARTY, None),
        (CONNECTOR, ToolOrigin.THIRD_PARTY, None),
        (HTTP_CONNECTOR, ToolOrigin.THIRD_PARTY, None),
        (OPEN_API, None, "the API that the schema of the target describes is not read"),
        (SMITHY, None, "the API that the schema of the target describes is not read"),
        (INFERENCE, None, UNKNOWN_TARGET_TYPE),
    ],
)
def test_target_gives_a_tool_with_the_origin_of_its_type(
    configuration: dict[str, Any], origin: ToolOrigin | None, origin_gap: str | None
) -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", configuration)])
    if "lambda" in configuration.get("mcp", {}):
        account.function("lookup", "LookupRole")
    snapshot = account.collect()
    crm = tool(snapshot, f"{GW}/crm")
    assert crm.origin is origin
    assert gaps(snapshot).get(f"{GW}/crm.origin") == origin_gap
    assert crm.effect is None
    assert {f"{GW}/crm.reads", f"{GW}/crm.writes", f"{GW}/crm.sends_to"} <= gaps(snapshot).keys()
    assert gaps(snapshot)[f"{GW}/crm.callers"] == GATEWAY_CALLERS


def test_the_type_comes_from_the_configuration_when_the_summary_has_none() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)])
    assert tool(account.collect(), f"{GW}/crm").origin is ToolOrigin.THIRD_PARTY


def test_unknown_target_type_has_an_unknown_effect_and_origin() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", INFERENCE)])
    reasons = gaps(account.collect())
    assert reasons[f"{GW}/crm.effect"] == UNKNOWN_TARGET_TYPE
    assert reasons[f"{GW}/crm.origin"] == UNKNOWN_TARGET_TYPE


def test_known_target_type_leaves_its_effect_unread() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", API_GATEWAY)])
    assert gaps(account.collect())[f"{GW}/crm.effect"] == TARGET_EFFECT


def test_lambda_target_runs_as_the_role_of_its_function() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", lambda_target(lambda_arn("lookup")))])
    account.function("lookup", "LookupRole")
    snapshot = account.collect()
    assert edges(snapshot, EdgeKind.RUNS_AS) == {(f"{GW}/crm", "identity/LookupRole")}


def test_role_of_a_lambda_target_reaches_the_tool_of_its_function() -> None:
    """The function of a gateway target is named by its ARN; the target's tool is the target."""
    account = Account(with_iam=True)
    runtime(account)
    gateway(account, "crm-gw", [target("crm", lambda_target(lambda_arn("lookup")))])
    account.function("lookup", "LookupRole")
    update = {"Effect": "Allow", "Action": "lambda:UpdateFunctionCode", "Resource": "*"}
    account.role_policies("LookupRole", inline={"tool": {"Statement": [update]}})
    snapshot = account.collect()
    reached = {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }
    assert reached == {("identity/LookupRole", f"{GW}/crm"): AccessLevel.WRITE}


def test_lambda_target_in_another_account_has_an_unknown_origin() -> None:
    other = lambda_arn("lookup").replace(ACCOUNT, "999999999999")
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", lambda_target(other))])
    account.functions.add_response(
        "get_function_configuration",
        {"FunctionName": "lookup", "Role": role("LookupRole")},
        {"FunctionName": other},
    )
    snapshot = account.collect()
    assert tool(snapshot, f"{GW}/crm").origin is None
    assert gaps(snapshot)[f"{GW}/crm.origin"] == "the function belongs to another AWS account"


def test_mcp_server_that_is_a_runtime_of_the_account_is_not_third_party() -> None:
    endpoint = (
        f"https://bedrock-agentcore.{REGION}.amazonaws.com/runtimes/"
        f"{quote(f'arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/mcp-Xy789', safe='')}"
        "/invocations?qualifier=DEFAULT"
    )
    account = Account()
    runtime(account, ("mcp-Xy789", {}))
    gateway(account, "crm-gw", [target("crm", {"mcp": {"mcpServer": {"endpoint": endpoint}}})])
    snapshot = account.collect()
    assert tool(snapshot, f"{GW}/crm").origin is ToolOrigin.APPLICATION
    assert "bedrock-agentcore." not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    "template",
    [
        # The ARN is in the right place, but the host is not AgentCore.
        "https://mcp.example.net/runtimes/{arn}/invocations",
        # The host is AgentCore, but the ARN is only in the query.
        "https://bedrock-agentcore.{region}.amazonaws.com/other?runtime={arn}",
        # The ARN is a prefix of the path segment, not the whole segment.
        "https://bedrock-agentcore.{region}.amazonaws.com/runtimes/{arn}-x/invocations",
        # Another region's host.
        "https://bedrock-agentcore.us-west-2.amazonaws.com/runtimes/{arn}/invocations",
    ],
)
def test_mcp_server_that_only_mentions_a_runtime_stays_third_party(template: str) -> None:
    arn = quote(f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/mcp-Xy789", safe="")
    endpoint = template.format(arn=arn, region=REGION)
    account = Account()
    runtime(account, ("mcp-Xy789", {}))
    gateway(account, "crm-gw", [target("crm", {"mcp": {"mcpServer": {"endpoint": endpoint}}})])
    assert tool(account.collect(), f"{GW}/crm").origin is ToolOrigin.THIRD_PARTY


# Outbound credential providers


def oauth(name: str) -> dict[str, Any]:
    return {
        "credentialProviderType": "OAUTH",
        "credentialProvider": {
            "oauthCredentialProvider": {
                "providerArn": f"{PROVIDER}/{name}",
                "scopes": [CANARY],
                "customParameters": {"k": CANARY},
                "defaultReturnUrl": f"https://{CANARY}.example.com",
            }
        },
    }


API_KEY = {
    "credentialProviderType": "API_KEY",
    "credentialProvider": {
        "apiKeyCredentialProvider": {
            "providerArn": f"{PROVIDER.replace('oauth2', 'apikey')}/crm-key",
            "credentialParameterName": CANARY,
            "credentialPrefix": CANARY,
        }
    },
}
GATEWAY_ROLE = {"credentialProviderType": "GATEWAY_IAM_ROLE"}


def test_oauth_and_api_key_providers_give_identities_that_the_tool_runs_as() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", OPEN_API, [oauth("crm-oauth"), API_KEY])])
    snapshot = account.collect()
    assert edges(snapshot, EdgeKind.RUNS_AS) == {
        (f"{GW}/crm", f"identity/{REGION}/credential/crm-oauth"),
        (f"{GW}/crm", f"identity/{REGION}/credential/crm-key"),
    }
    assert f"{GW}/crm.identity" not in gaps(snapshot)
    assert f"identity/{REGION}/credential/crm-oauth.roles" in gaps(snapshot)


def test_gateway_role_is_the_identity_of_a_target_that_uses_it() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", API_GATEWAY, [GATEWAY_ROLE])])
    assert edges(account.collect(), EdgeKind.RUNS_AS) == {(f"{GW}/crm", "identity/GatewayRole")}


@pytest.mark.parametrize("kind", ["CALLER_IAM_CREDENTIALS", "JWT_PASSTHROUGH", "JWT_SVID"])
def test_caller_credentials_give_no_identity(kind: str) -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", API_GATEWAY, [{"credentialProviderType": kind}])])
    snapshot = account.collect()
    assert edges(snapshot, EdgeKind.RUNS_AS) == set()
    assert gaps(snapshot)[f"{GW}/crm.identity"] == GATEWAY_CALLS


# Policy engine and authorizer


@pytest.mark.parametrize(
    ("authorizer", "engine", "reason"),
    [
        (
            "CUSTOM_JWT",
            "ENFORCE",
            "gateway authorizer: JWT; policy engine enforces (policies not read)",
        ),
        ("AWS_IAM", "LOG_ONLY", "gateway authorizer: IAM; policy engine only logs"),
        ("NONE", None, "gateway authorizer: none; no policy engine"),
        ("AUTHENTICATE_ONLY", None, "gateway authorizer: authentication only; no policy engine"),
    ],
)
def test_authorizer_and_policy_engine_only_explain_a_gap(
    authorizer: str, engine: str | None, reason: str
) -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", API_GATEWAY)], authorizer, engine)
    snapshot = account.collect()
    crm = tool(snapshot, f"{GW}/crm")
    assert gaps(snapshot)[f"{GW}/crm.per_user_authorization"] == reason
    assert crm.per_user_authorization is None
    assert all(edge.approval is None for edge in snapshot.edges)


def test_policy_engine_with_an_unrecognised_mode_is_not_reported_as_absent() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", API_GATEWAY)], engine="SHADOW")
    reason = gaps(account.collect())[f"{GW}/crm.per_user_authorization"]
    assert reason == f"gateway authorizer: JWT; {POLICY_ENGINE_UNKNOWN}"


# The link between a runtime and a gateway


def linked(
    tmp_path: Path, approval: str = "human", tool_key: str = f"{REGION}/crm-gw/crm"
) -> Snapshot:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)])
    collected = account.collect()
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "agents": {f"{REGION}/support_agent-AbC123": {"tools": [{tool_key: approval}]}},
                "tools": {tool_key: {}},
            }
        )
    )
    return supplement(collected, ManifestCollector(path).collect())


def test_unlinked_runtime_and_gateway_tool_each_have_a_gap() -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)])
    snapshot = account.collect()
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == set()
    assert gaps(snapshot)[f"agent/{REGION}/support_agent-AbC123.tools"] == RUNTIME_TOOLS
    assert gaps(snapshot)[f"{GW}/crm.callers"] == GATEWAY_CALLERS


def test_a_manifest_links_the_runtime_to_the_tool_and_closes_both_gaps(tmp_path: Path) -> None:
    snapshot = linked(tmp_path)
    invoke = [edge for edge in snapshot.edges if edge.kind is EdgeKind.CAN_INVOKE]
    assert [(edge.source, edge.target, edge.approval) for edge in invoke] == [
        (f"agent/{REGION}/support_agent-AbC123", f"{GW}/crm", Approval.HUMAN)
    ]
    scopes = gaps(snapshot)
    assert f"agent/{REGION}/support_agent-AbC123.tools" not in scopes
    assert f"{GW}/crm.callers" not in scopes
    # What the manifest does not state stays a gap.
    assert f"{GW}/crm.effect" in scopes


def test_a_manifest_tool_that_matches_nothing_leaves_the_collected_tool_unlinked(
    tmp_path: Path,
) -> None:
    # Intent: spec item 6, a link is only what a manifest states with the collected id.
    snapshot = linked(tmp_path, tool_key=f"{REGION}/crm-gw/typo")
    targets = {edge.target for edge in snapshot.edges if edge.kind is EdgeKind.CAN_INVOKE}
    assert targets == {f"tool/{REGION}/crm-gw/typo"}
    assert f"{GW}/crm.callers" in gaps(snapshot)


def memory_tenant_statuses(snapshot: Snapshot) -> list[Status]:
    return [
        finding.status
        for finding in analyze(snapshot).findings
        if finding.rule_id == "memory_without_tenant_isolation"
    ]


def test_a_manifest_states_the_memory_of_a_runtime_and_the_memory_rules_judge_it(
    tmp_path: Path,
) -> None:
    # Intent: docs/specs/mcp-delegation-memory.md item 8. The gaps close only when a manifest
    # lists the memory, and from then on the memory rules report on it.
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    collected = account.collect()
    agent_id = f"agent/{REGION}/support_agent-AbC123"
    assert {f"{agent_id}.reads_memory", f"{agent_id}.writes_memory"} <= gaps(collected).keys()
    assert memory_tenant_statuses(collected) == []
    assert analyze(collected).memory_unjudged_agents == (agent_id,)
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "agents": {
                    f"{REGION}/support_agent-AbC123": {
                        "reads_memory": ["support-memory"],
                        "writes_memory": ["support-memory"],
                    }
                },
                "agent_memory": {"support-memory": {"scope": "user"}},
            }
        )
    )
    snapshot = supplement(collected, ManifestCollector(path).collect())
    assert f"{agent_id}.reads_memory" not in gaps(snapshot)
    assert f"{agent_id}.writes_memory" not in gaps(snapshot)
    assert memory_tenant_statuses(snapshot) == [Status.UNKNOWN]
    assert analyze(snapshot).memory_unjudged_agents == ()


# Audit logging of runtimes
#
# The section "AgentCore runtimes" of docs/specs/aws-logging.md. Each case collects one runtime in a
# region where only the trails differ.

SUPPORT = f"agent/{REGION}/support_agent-AbC123"


def runtime_trail(
    *fields: dict[str, Any], logging: bool | None = True
) -> Callable[[Account], None]:
    base = [
        {"Field": "eventCategory", "Equals": ["Data"]},
        {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Runtime"]},
    ]
    return with_trail([{"Name": "runtimes", "FieldSelectors": [*base, *fields]}], logging)


@pytest.mark.parametrize(
    ("trails", "stores", "expected", "reason"),
    [
        pytest.param(runtime_trail(), None, None, RUNTIME_TOOL_CALLS, id="covered"),
        pytest.param(runtime_trail(logging=False), (), False, None, id="trail not logging"),
        pytest.param(no_trail, (), False, None, id="no trail"),
        pytest.param(no_trail, ("lake",), None, EVENT_DATA_STORE, id="event data store"),
        pytest.param(
            runtime_trail({"Field": "eventName", "Equals": ["InvokeAgentRuntime"]}, logging=None),
            None,
            None,
            MAY_EXCLUDE,
            id="event name filter",
        ),
        pytest.param(foreign_trail, None, None, OTHER_TRAIL_ACCOUNT, id="other account"),
        pytest.param(
            deny_describe, None, None, "DescribeTrails failed: AccessDeniedException", id="denied"
        ),
    ],
)
def test_runtime_logging_comes_from_the_trails_that_record_its_invocations(
    trails: Callable[[Account], None],
    stores: tuple[str, ...] | None,
    expected: bool | None,
    reason: str | None,
) -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    trails(account)
    if stores is not None:
        account.stores(*stores)
    snapshot = account.collect()
    assert agent_logging(snapshot, SUPPORT) is expected
    # A covered runtime lacks only its tool calls, which a manifest can state; see supplement.
    field = "tool_call_logging" if reason == RUNTIME_TOOL_CALLS else "audit_logging"
    assert gaps(snapshot).get(f"{SUPPORT}.{field}") == reason
    assert not any(
        scope in gaps(snapshot)
        for scope in (f"{SUPPORT}.audit_logging", f"{SUPPORT}.tool_call_logging")
        if scope != f"{SUPPORT}.{field}"
    )
    assert CANARY not in snapshot.model_dump_json()


def test_an_agent_and_a_runtime_of_one_region_read_the_trails_once() -> None:
    account = helper_account(REGION)
    runtime(account, ("support_agent-AbC123", {}))
    # The account queues one DescribeTrails, GetEventSelectors and GetTrailStatus; Stubber
    # rejects a second call of any of them.
    snapshot = account.collect()
    assert agent_logging(snapshot, f"agent/{REGION}/Helper") is True
    assert agent_logging(snapshot, SUPPORT) is None
    assert gaps(snapshot)[f"{SUPPORT}.tool_call_logging"] == RUNTIME_TOOL_CALLS


def test_a_trail_for_agents_only_leaves_the_runtime_of_the_region_not_logged() -> None:
    account = helper_account(REGION)
    runtime(account, ("support_agent-AbC123", {}))
    account.trails([trail()])
    account.selectors(TRAIL_ARN, COVERING[:1])
    account.status(TRAIL_ARN, True)
    account.stores()
    snapshot = account.collect()
    assert agent_logging(snapshot, f"agent/{REGION}/Helper") is True
    assert agent_logging(snapshot, SUPPORT) is False


# Failures


@pytest.mark.parametrize(
    ("operation", "method", "scope"),
    [
        ("ListAgentRuntimes", "list_agent_runtimes", f"region/{REGION}.runtimes"),
        ("GetAgentRuntime", "get_agent_runtime", f"agent/{REGION}/support_agent-AbC123"),
        ("ListGateways", "list_gateways", f"region/{REGION}.gateways"),
        ("GetGateway", "get_gateway", f"gateway/{REGION}/crm-gw.targets"),
        ("ListGatewayTargets", "list_gateway_targets", f"gateway/{REGION}/crm-gw.targets"),
        ("GetGatewayTarget", "get_gateway_target", f"{GW}/crm.origin"),
    ],
)
def test_denied_call_is_a_gap_that_names_the_operation(
    operation: str, method: str, scope: str
) -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}), deny=method)
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)], deny=method)
    snapshot = account.collect()
    assert gaps(snapshot)[scope] == f"{operation} failed: AccessDeniedException"
    assert CANARY not in snapshot.model_dump_json()


def test_a_target_that_cannot_be_read_is_still_a_tool_with_an_unknown_origin() -> None:
    account = Account()
    runtime(account)
    gateway(
        account,
        "crm-gw",
        [target("crm", MCP_SERVER, target_type="MCP_SERVER")],
        deny="get_gateway_target",
    )
    snapshot = account.collect()
    assert tool(snapshot, f"{GW}/crm").origin is None
    failure = "GetGatewayTarget failed: AccessDeniedException"
    assert gaps(snapshot)[f"{GW}/crm.origin"] == failure
    # The details name the credential providers, so the identity is unread, not absent.
    assert gaps(snapshot)[f"{GW}/crm.identity"] == failure
    assert f"{GW}/crm.effect" in gaps(snapshot)
    assert gaps(snapshot)[f"{GW}/crm.effect"] == TARGET_EFFECT


def test_an_unread_target_without_a_summary_type_has_the_failure_as_its_effect_reason() -> None:
    account = Account()
    runtime(account)
    gateway(account, "crm-gw", [target("crm", MCP_SERVER)], deny="get_gateway_target")
    reasons = gaps(account.collect())
    assert reasons[f"{GW}/crm.effect"] == "GetGatewayTarget failed: AccessDeniedException"


def test_region_without_the_agentcore_endpoint_keeps_its_bedrock_agents() -> None:
    account = Account()
    account.has_agentcore = True
    account.no_harness_call = True
    account.knowledge_bases()
    account.agents("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")

    class Unreachable:
        def __getattr__(self, name: str) -> Any:
            def fail(**_: Any) -> None:
                raise EndpointConnectionError(endpoint_url=f"https://{CANARY}.example.com")

            return fail

    account.clients = replace(account.clients, agentcore=Unreachable())
    snapshot = account.collect()
    assert f"agent/{REGION}/Helper" in {node.id for node in snapshot.nodes}
    assert gaps(snapshot)[f"region/{REGION}.agentcore"] == (
        "ListAgentRuntimes: EndpointConnectionError"
    )
    assert CANARY not in snapshot.model_dump_json()


def test_runtimes_gateways_and_targets_count_towards_the_limit() -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    gateway(
        account,
        "crm-gw",
        [target("first", API_GATEWAY), target("second", API_GATEWAY)],
        read=1,
    )
    snapshot = account.collect(max_resources=3)
    ids = {node.id for node in snapshot.nodes}
    assert gaps(snapshot)["region.limit"] == OVER_LIMIT
    assert {f"agent/{REGION}/support_agent-AbC123", f"{GW}/first"} <= ids
    assert f"{GW}/second" not in ids


def test_paginated_runtimes_are_read_to_the_end() -> None:
    account = Account()
    account.has_agentcore = True
    account.knowledge_bases()
    account.agents()
    client = account.agentcore
    for name, token in (("first-AAA", "next"), ("second-BBB", None)):
        summary = {
            "agentRuntimeArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{name}",
            "agentRuntimeId": name,
            "agentRuntimeVersion": "1",
            "agentRuntimeName": name.split("-")[0],
            "description": "d",
            "lastUpdatedAt": WHEN,
            "status": "READY",
        }
        client.add_response(
            "list_agent_runtimes",
            {"agentRuntimes": [summary], **({"nextToken": token} if token else {})},
            {"nextToken": "next"} if name == "second-BBB" else {},
        )
    for name in ("first-AAA", "second-BBB"):
        client.add_response(
            "get_agent_runtime",
            {
                "agentRuntimeArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/{name}",
                "agentRuntimeName": name.split("-")[0],
                "agentRuntimeId": name,
                "agentRuntimeVersion": "1",
                "createdAt": WHEN,
                "lastUpdatedAt": WHEN,
                "roleArn": role("RuntimeRole"),
                "status": "READY",
                "lifecycleConfiguration": {},
            },
            {"agentRuntimeId": name},
        )
    client.add_response("list_gateways", {"items": []}, {})
    account.has_runtime = True
    ids = {node.id for node in account.collect().nodes if node.kind == "agent"}
    assert ids == {f"agent/{REGION}/first-AAA", f"agent/{REGION}/second-BBB"}


# Policies of runtime and gateway roles
#
# Section 8 of docs/specs/iam-policies.md. Roles are read in the order of their ARNs, and a call
# that is not queued fails the Stubber, so each test queues exactly the roles that must be read.

INDEX = f"index/{REGION}/ContractsIndex"
HELPER_MODEL = f"model/{REGION}/Helper"
RUNTIME_ID = "support_agent-AbC123"


def runtime_account() -> Account:
    """A Bedrock agent with a model and a knowledge base, and a runtime, read with IAM."""
    account = Account(with_iam=True)
    account.knowledge_bases("ContractsIndex")
    account.data_sources("ContractsIndex")
    account.agents("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT", "ContractsIndex")
    runtime(account, (RUNTIME_ID, {}))
    return account


def allow(*statements: tuple[str | list[str], str]) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": CANARY, "Effect": "Allow", "Action": action, "Resource": resource}
            for action, resource in statements
        ],
    }


MODEL_AND_INDEX = allow(("bedrock:InvokeModel", MODEL_ARN), ("bedrock:Retrieve", KB_ARN))


def excess_access(snapshot: Snapshot) -> dict[str, tuple[Status, str]]:
    return {
        finding.resource_id: (finding.status, finding.message)
        for finding in analyze(snapshot).findings
        if finding.rule_id == "identity_with_excess_access"
    }


def test_runtime_role_reaches_models_and_knowledge_whose_use_is_unknown() -> None:
    """Spec 8: the code of a runtime chooses its models and knowledge, so access is not unused."""
    account = runtime_account()
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("RuntimeRole", inline={"runtime": MODEL_AND_INDEX})
    snapshot = account.collect()
    assert roles_of(snapshot) == {
        ("identity/AgentRole", INDEX): AccessLevel.READ,
        ("identity/AgentRole", HELPER_MODEL): AccessLevel.READ,
        ("identity/RuntimeRole", INDEX): AccessLevel.READ,
        ("identity/RuntimeRole", HELPER_MODEL): AccessLevel.READ,
    }
    assert "identity/RuntimeRole.roles" not in gaps(snapshot)
    assert excess_access(snapshot) == {
        "identity/AgentRole": (Status.PASS, "'AgentRole' has only the access its agents use."),
        "identity/RuntimeRole": (
            Status.UNKNOWN,
            "Whether the agents of 'RuntimeRole' use 'contractsindex', "
            "'anthropic.claude-example-v1 for Helper' is not known.",
        ),
    }
    content = snapshot.model_dump_json()
    assert CANARY not in content
    assert ACCOUNT not in content


def test_runtime_role_that_can_change_a_knowledge_base_has_excess_access() -> None:
    """Spec 8: a runtime that uses a knowledge base reads it; a write needs a stated tool."""
    account = runtime_account()
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies(
        "RuntimeRole",
        inline={"runtime": allow((["bedrock:Retrieve", "bedrock:DeleteKnowledgeBase"], KB_ARN))},
    )
    assert excess_access(account.collect())["identity/RuntimeRole"] == (
        Status.FAIL,
        "'RuntimeRole' has excess access to 'contractsindex' (has write, needs read at most).",
    )


def test_a_manifest_that_states_what_a_runtime_uses_lets_its_role_pass(tmp_path: Path) -> None:
    """Spec 8: stating models and knowledge closes both gaps, and the rule judges the role."""
    account = runtime_account()
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("RuntimeRole", inline={"runtime": MODEL_AND_INDEX})
    collected = account.collect()
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "support",
                "last_reviewed": WHEN.date(),
                "agents": {
                    f"{REGION}/{RUNTIME_ID}": {
                        "models": [f"{REGION}/Helper"],
                        "knowledge": [f"{REGION}/ContractsIndex"],
                    }
                },
                "models": {f"{REGION}/Helper": {}},
                "knowledge_sources": {f"{REGION}/ContractsIndex": {}},
            }
        )
    )
    snapshot = supplement(collected, ManifestCollector(path).collect())
    assert f"agent/{REGION}/{RUNTIME_ID}.models" not in gaps(snapshot)
    assert f"agent/{REGION}/{RUNTIME_ID}.knowledge" not in gaps(snapshot)
    assert excess_access(snapshot)["identity/RuntimeRole"] == (
        Status.PASS,
        "'RuntimeRole' has only the access its agents use.",
    )


def test_gateway_role_is_read_when_a_target_signs_with_it() -> None:
    """Spec 8: the role is the identity of the tool, judged like the role of a function."""
    account = runtime_account()
    gateway(account, "crm-gw", [target("crm", API_GATEWAY, [GATEWAY_ROLE])])
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("GatewayRole", inline={"gateway": allow(("bedrock:Retrieve", KB_ARN))})
    account.role_policies("RuntimeRole")
    snapshot = account.collect()
    assert roles_of(snapshot)[("identity/GatewayRole", INDEX)] is AccessLevel.READ
    results = excess_access(snapshot)
    # No tool states that it reads the knowledge base, as for the role of a function.
    assert results["identity/GatewayRole"] == (
        Status.FAIL,
        "'GatewayRole' has excess access to 'contractsindex' (unused).",
    )
    # A role that reaches nothing in the snapshot is left out, as for every other role.
    assert "identity/RuntimeRole" not in results


def test_gateway_role_is_not_read_when_no_target_signs_with_it() -> None:
    account = runtime_account()
    gateway(account, "crm-gw", [target("crm", API_GATEWAY)])
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("RuntimeRole", inline={"runtime": MODEL_AND_INDEX})
    snapshot = account.collect()
    assert "identity/GatewayRole" not in {node.id for node in snapshot.nodes}
    assert not [scope for scope in gaps(snapshot) if "GatewayRole" in scope]


def test_runtime_role_that_invokes_the_function_of_a_gateway_tool_is_not_unused() -> None:
    """Spec 8: the code of a runtime may call any tool, so a role on one is not unused."""
    account = Account(with_iam=True)
    runtime(account, (RUNTIME_ID, {}))
    gateway(account, "crm-gw", [target("crm", lambda_target(lambda_arn("lookup")))])
    account.function("lookup", "LookupRole")
    account.role_policies("LookupRole")
    invoke = allow(("lambda:InvokeFunction", lambda_arn("lookup")))
    account.role_policies("RuntimeRole", inline={"runtime": invoke})
    snapshot = account.collect()
    assert roles_of(snapshot) == {("identity/RuntimeRole", f"{GW}/crm"): AccessLevel.READ}
    assert excess_access(snapshot)["identity/RuntimeRole"] == (
        Status.UNKNOWN,
        "Whether the agents of 'RuntimeRole' use 'crm' is not known.",
    )


@pytest.mark.parametrize("name", ["GatewayRole", "RuntimeRole"])
@pytest.mark.parametrize("operation", ["get_role", "list_role_policies", "get_role_policy"])
def test_denied_iam_call_for_a_runtime_or_gateway_role_is_a_gap(name: str, operation: str) -> None:
    """Spec 1: a role that cannot be read gets no access and never passes."""
    account = runtime_account()
    gateway(account, "crm-gw", [target("crm", API_GATEWAY, [GATEWAY_ROLE])])
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    for role_name in ("GatewayRole", "RuntimeRole"):
        policies = {"own": MODEL_AND_INDEX}
        if role_name == name:
            account.role_policies(role_name, inline=policies, fail_at=operation)
        else:
            account.role_policies(role_name, inline=policies)
    snapshot = account.collect()
    call = "".join(part.capitalize() for part in operation.split("_"))
    assert gaps(snapshot)[f"identity/{name}.roles"] == f"{call} failed: AccessDenied"
    assert not [source for source, _ in roles_of(snapshot) if source == f"identity/{name}"]
    assert excess_access(snapshot)[f"identity/{name}"] == (
        Status.UNKNOWN,
        f"The policies of '{name}' are not fully known.",
    )
    assert CANARY not in snapshot.model_dump_json()


def test_runtime_role_of_another_account_is_not_read() -> None:
    """Spec 1: no IAM call is queued for it, so a read would fail the Stubber."""
    account = Account(with_iam=True)
    runtime(account, (RUNTIME_ID, {"roleArn": "arn:aws:iam::999999999999:role/ForeignRole"}))
    snapshot = account.collect()
    assert gaps(snapshot)["identity/ForeignRole.roles"] == Reason.OTHER_ACCOUNT.value
    assert roles_of(snapshot) == {}
    assert "999999999999" not in snapshot.model_dump_json()


@pytest.mark.parametrize("holder", ["runtime", "gateway"])
def test_a_region_without_bedrock_agents_names_its_knowledge_bases_with_its_account(
    holder: str,
) -> None:
    """The account comes from the runtime or gateway ARN, so a literal grant is certain."""
    account = Account(with_iam=True)
    account.knowledge_bases("ContractsIndex")
    account.data_sources("ContractsIndex")
    account.agents()
    if holder == "runtime":
        runtime(account, (RUNTIME_ID, {}))
    else:
        runtime(account)
        gateway(account, "crm-gw", [target("crm", API_GATEWAY, [GATEWAY_ROLE])])
    name = "RuntimeRole" if holder == "runtime" else "GatewayRole"
    account.role_policies(name, inline={"own": allow(("bedrock:Retrieve", KB_ARN))})
    snapshot = account.collect()
    assert roles_of(snapshot) == {(f"identity/{name}", INDEX): AccessLevel.READ}
    assert f"identity/{name}.roles" not in gaps(snapshot)


# Content that is received but never kept


def test_canary_values_in_every_dropped_field_never_reach_the_snapshot() -> None:
    account = Account()
    runtime(account, ("support_agent-AbC123", {"authorizerConfiguration": AUTHORIZER}))
    gateway(
        account,
        "crm-gw",
        [
            target("lambda", lambda_target(lambda_arn("lookup")), [oauth("crm-oauth")]),
            target("openapi", OPEN_API, [API_KEY]),
            target("smithy", SMITHY),
            target("api", API_GATEWAY),
            target("connector", CONNECTOR),
            target("mcp", MCP_SERVER),
            target("pass", PASSTHROUGH),
            target("rt", runtime_target(RUNTIME_ARN)),
        ],
        engine="ENFORCE",
    )
    account.function("lookup", "LookupRole")
    content = account.collect().model_dump_json()
    assert CANARY not in content
    assert ACCOUNT not in content


def test_a_region_with_only_runtimes_reads_no_detector_and_keeps_model_settings_open() -> None:
    """Source: docs/specs/deployment-settings-collectors.md, out of scope: the code of a runtime
    chooses its model and the service behind it, so the region's settings say nothing about it."""

    class Recording:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def __getattr__(self, name: str) -> Any:
            def record(**_: Any) -> dict[str, Any]:
                self.calls.append(name)
                return {"DetectorIds": []}

            return record

    account = Account()
    runtime(account, ("support_agent-AbC123", {}))
    guardduty = Recording()
    account.clients = replace(account.clients, guardduty=guardduty)
    snapshot = account.collect()
    assert guardduty.calls == []
    model_id = f"model/{REGION}/support_agent-AbC123"
    model = next(node for node in snapshot.nodes if node.id == model_id)
    assert isinstance(model, ModelDeployment)
    assert (model.network_exposure, model.request_logging, model.threat_protection) == (
        None,
        None,
        None,
    )
    found = gaps(snapshot)
    for field in ("network_exposure", "request_logging", "threat_protection"):
        assert f"{model_id}.{field}" not in found
    assert f"{SUPPORT}.models" in found
