"""The account collector, against responses that botocore checks with its own service model.

No test calls AWS. Stubber rejects a request or a response that does not match the model, so the
field names used here are the ones that AWS defines.
"""

import builtins
import json
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import boto3  # pyright: ignore[reportMissingTypeStubs]
import pytest
from botocore.exceptions import (  # pyright: ignore[reportMissingTypeStubs]
    EndpointConnectionError,
    NoCredentialsError,
)
from botocore.stub import Stubber  # pyright: ignore[reportMissingTypeStubs]

from wardscape.collectors import bedrock
from wardscape.collectors.base import CollectionError
from wardscape.collectors.bedrock_account import (
    DETECTOR_UNCLEAR,
    ELSEWHERE,
    INSTALL_HINT,
    MAX_QUALIFIERS,
    NO_AI_PROTECTION,
    OVER_LIMIT,
    SEVERAL_VERSIONS,
    TOO_MANY_QUALIFIERS,
    UNCLEAR,
    BedrockAccountCollector,
    Clients,
)
from wardscape.collectors.bedrock_accounts import BedrockAccountsCollector
from wardscape.collectors.cloudformation import CloudFormationCollector
from wardscape.collectors.iam import Reason
from wardscape.model.edges import EdgeKind
from wardscape.model.nodes import (
    AccessLevel,
    Agent,
    AgentMemory,
    Approval,
    DataStore,
    ExternalInput,
    ModelDeployment,
    Provenance,
    Tool,
    ToolEffect,
    ToolOrigin,
    Trust,
)
from wardscape.model.snapshot import Snapshot

EXAMPLE = Path(__file__).parents[2] / "examples" / "bedrock-assistant"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)
ACCOUNT = "123456789012"
REGION = "eu-central-1"
CANARY = "CANARY-5d1e"


def role(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{CANARY}-trail"
# GuardDuty detector ids are 32 lowercase hexadecimal characters; this one holds the canary code.
DETECTOR = "5d1e0000000000000000000000000000"
COVERING = [
    {
        "Name": "agent calls",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::Bedrock::AgentAlias"]},
        ],
    },
    {
        "Name": "runtime calls",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Runtime"]},
        ],
    },
    {
        "Name": "gateway calls",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Gateway"]},
        ],
    },
]


def trail(arn: str = TRAIL_ARN, multi: bool = True, home: str = REGION) -> dict[str, Any]:
    return {
        "Name": f"{CANARY}-trail",
        "TrailARN": arn,
        "HomeRegion": home,
        "IsMultiRegionTrail": multi,
        "S3BucketName": f"{CANARY}-bucket",
    }


def lambda_arn(name: str) -> str:
    return f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}"


# The policy that Lambda keeps for a function that a Bedrock agent calls: the service may invoke
# it, for requests from the account's agents. It names no role.
BEDROCK_INVOKES: dict[str, Any] = {
    "Version": "2012-10-17",
    "Id": "default",
    "Statement": [
        {
            "Sid": "AllowBedrockAgents",
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:act",
            "Condition": {
                "StringEquals": {"AWS:SourceAccount": ACCOUNT},
                "ArnLike": {"AWS:SourceArn": f"arn:aws:bedrock:{REGION}:{ACCOUNT}:agent/*"},
            },
        }
    ],
}


class Account:
    """Stubbed clients. Each method queues the responses of one part of the account."""

    def __init__(self, region: str = REGION, with_iam: bool = False) -> None:
        self.region = region
        options = {
            "region_name": region,
            "aws_access_key_id": "testing",
            "aws_secret_access_key": "testing",
        }
        # boto3 has no type information, so the clients and their stubs are Any.
        aws: Any = boto3
        self.clients = Clients(
            agent=aws.client("bedrock-agent", **options),
            bedrock=aws.client("bedrock", **options),
            functions=aws.client("lambda", **options),
            agentcore=aws.client("bedrock-agentcore-control", **options),
            cloudtrail=aws.client("cloudtrail", **options),
            guardduty=aws.client("guardduty", **options),
            iam=aws.client("iam", **options) if with_iam else None,
        )
        stubber: Any = Stubber
        self.agent: Any = stubber(self.clients.agent)
        self.bedrock: Any = stubber(self.clients.bedrock)
        self.functions: Any = stubber(self.clients.functions)
        self.agentcore: Any = stubber(self.clients.agentcore)
        self.iam: Any = stubber(self.clients.iam) if with_iam else None
        self.has_agentcore = False
        self.runtimes_queued = False
        self.gateways_queued = False
        self.harnesses_queued = False
        # A test that stops the AgentCore reads before ListHarnesses sets this.
        self.no_harness_call = False
        self.cloudtrail: Any = stubber(self.clients.cloudtrail)
        self.guardduty: Any = stubber(self.clients.guardduty)
        # The collector reads model logging once per region that holds a collected agent, and
        # the trails once per region that holds a collected agent, runtime or gateway.
        self.has_agent = False
        self.has_runtime = False
        self.has_gateway = False
        self.bases_queued = False
        self.model_queued = False
        self.trails_queued = False
        # GuardDuty is read once per region that holds a Bedrock agent.
        self.detector_queued = False

    def no_agentcore(self) -> None:
        """An account without runtimes and gateways, as the Bedrock tests assume."""
        self.has_agentcore = True
        self.agentcore.add_response("list_agent_runtimes", {"agentRuntimes": []}, {})
        self.agentcore.add_response("list_gateways", {"items": []}, {})
        self.agentcore.add_response("list_harnesses", {"harnesses": []}, {})
        self.harnesses_queued = True

    def stubs(self) -> list[Any]:
        stubs = [
            self.agent,
            self.bedrock,
            self.functions,
            self.cloudtrail,
            self.agentcore,
            self.guardduty,
        ]
        return stubs if self.iam is None else [*stubs, self.iam]

    def finish(self) -> None:
        """Queue what a fully logged account with AI Protection on answers, unless a test did."""
        if self.has_agent and not self.model_queued:
            self.model_logging(True)
        if self.has_agent and not self.detector_queued:
            self.detector()
        if (self.has_agent or self.has_runtime or self.has_gateway) and not self.trails_queued:
            self.trails([trail()])
            self.selectors(TRAIL_ARN, COVERING)
            self.status(TRAIL_ARN, True)

    def collect(self, max_resources: int = 500) -> Snapshot:
        if not self.has_agentcore:
            self.no_agentcore()
        elif self.runtimes_queued and not self.gateways_queued:
            # Runtimes without a gateway: the account still answers ListGateways, with none.
            self.agentcore.add_response("list_gateways", {"items": []}, {})
        if self.has_agentcore and not self.harnesses_queued and not self.no_harness_call:
            self.agentcore.add_response("list_harnesses", {"harnesses": []}, {})
        self.finish()
        with ExitStack() as stack:
            for stub in self.stubs():
                stack.enter_context(stub)
            snapshot = BedrockAccountCollector(
                [self.region],
                clients={self.region: self.clients},
                collected_at=WHEN,
                max_resources=max_resources,
            ).collect()
            for stub in self.stubs():
                stub.assert_no_pending_responses()
        return snapshot

    # Logging

    def model_logging(self, text: bool | None, destination: bool = True) -> None:
        self.model_queued = True
        config: dict[str, Any] = {}
        if destination:
            config["cloudWatchConfig"] = {
                "logGroupName": f"{CANARY}-group",
                "roleArn": role("LoggingRole"),
            }
        if text is not None:
            config["textDataDeliveryEnabled"] = text
        self.bedrock.add_response(
            "get_model_invocation_logging_configuration", {"loggingConfig": config}, {}
        )

    def model_logging_off(self) -> None:
        self.model_queued = True
        self.bedrock.add_response("get_model_invocation_logging_configuration", {}, {})

    def detector(self, status: str = "ENABLED", ai_protection: str | None = "ENABLED") -> None:
        """One GuardDuty detector, with AI Protection in the state given, or not listed if None."""
        self.detector_queued = True
        self.guardduty.add_response("list_detectors", {"DetectorIds": [DETECTOR]}, {})
        features: list[dict[str, Any]] = [{"Name": "CLOUD_TRAIL", "Status": "ENABLED"}]
        if ai_protection is not None:
            features.append({"Name": "AI_PROTECTION", "Status": ai_protection})
        self.guardduty.add_response(
            "get_detector",
            {
                "ServiceRole": role(f"{CANARY}-guardduty-role"),
                "Status": status,
                "Features": features,
                "Tags": {"owner": CANARY},
            },
            {"DetectorId": DETECTOR},
        )

    def no_detector(self) -> None:
        self.detector_queued = True
        self.guardduty.add_response("list_detectors", {"DetectorIds": []}, {})

    def trails(self, trail_list: list[dict[str, Any]]) -> None:
        self.trails_queued = True
        self.cloudtrail.add_response(
            "describe_trails", {"trailList": trail_list}, {"includeShadowTrails": True}
        )

    def selectors(self, arn: str, advanced: list[dict[str, Any]] | None = None) -> None:
        response: dict[str, Any] = {"TrailARN": arn}
        if advanced is None:
            response["EventSelectors"] = [{"ReadWriteType": "All", "IncludeManagementEvents": True}]
        else:
            response["AdvancedEventSelectors"] = advanced
        self.cloudtrail.add_response("get_event_selectors", response, {"TrailName": arn})

    def stores(self, *names: str) -> None:
        stores = [
            {"EventDataStoreArn": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:eventdatastore/{n}"}
            for n in names
        ]
        self.cloudtrail.add_response("list_event_data_stores", {"EventDataStores": stores}, {})

    def status(self, arn: str, logging: bool) -> None:
        self.cloudtrail.add_response("get_trail_status", {"IsLogging": logging}, {"Name": arn})

    # Knowledge bases

    def knowledge_bases(self, *names: str) -> None:
        self.bases_queued = True
        summaries = [
            {"knowledgeBaseId": name, "name": name.lower(), "status": "ACTIVE", "updatedAt": WHEN}
            for name in names
        ]
        self.agent.add_response("list_knowledge_bases", {"knowledgeBaseSummaries": summaries}, {})

    def data_sources(self, base: str, *sources: tuple[str, dict[str, Any]]) -> None:
        summaries = [
            {
                "knowledgeBaseId": base,
                "dataSourceId": source_id,
                "name": source_id.lower(),
                "status": "AVAILABLE",
                "updatedAt": WHEN,
            }
            for source_id, _ in sources
        ]
        self.agent.add_response(
            "list_data_sources", {"dataSourceSummaries": summaries}, {"knowledgeBaseId": base}
        )
        for source_id, configuration in sources:
            data_source = {
                "knowledgeBaseId": base,
                "dataSourceId": source_id,
                "name": source_id.lower(),
                "status": "AVAILABLE",
                "description": CANARY,
                "dataSourceConfiguration": configuration,
                "createdAt": WHEN,
                "updatedAt": WHEN,
            }
            self.agent.add_response(
                "get_data_source",
                {"dataSource": data_source},
                {"knowledgeBaseId": base, "dataSourceId": source_id},
            )

    # Agents

    def agents(self, *agent_ids: str) -> None:
        summaries = [
            {
                "agentId": agent_id,
                "agentName": agent_id,
                "agentStatus": "PREPARED",
                "updatedAt": WHEN,
            }
            for agent_id in agent_ids
        ]
        self.agent.add_response("list_agents", {"agentSummaries": summaries}, {})

    def aliases(self, agent_id: str, *versions: str) -> None:
        summaries = [
            {
                "agentAliasId": "TSTALIASID",
                "agentAliasName": "AgentTestAlias",
                "agentAliasStatus": "PREPARED",
                "routingConfiguration": [{"agentVersion": "DRAFT"}],
                "createdAt": WHEN,
                "updatedAt": WHEN,
            },
            *(
                {
                    "agentAliasId": f"LIVEALIAS{index}",
                    "agentAliasName": f"live-{index}",
                    "agentAliasStatus": "PREPARED",
                    "routingConfiguration": [{"agentVersion": version}],
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                }
                for index, version in enumerate(versions)
            ),
        ]
        self.agent.add_response(
            "list_agent_aliases", {"agentAliasSummaries": summaries}, {"agentId": agent_id}
        )

    def details(self, agent_id: str, version: str = "DRAFT", **fields: Any) -> None:
        self.has_agent = True
        details: dict[str, Any] = {
            "agentId": agent_id,
            "agentName": fields.pop("agentName", agent_id),
            "agentArn": f"arn:aws:bedrock:{REGION}:{ACCOUNT}:agent/{agent_id}",
            "agentStatus": "PREPARED",
            "idleSessionTTLInSeconds": 600,
            "agentResourceRoleArn": role("AgentRole"),
            # The service model requires at least 40 characters.
            "instruction": f"{CANARY} " * 8,
            "description": CANARY,
            "createdAt": WHEN,
            "updatedAt": WHEN,
            **fields,
        }
        if version == "DRAFT":
            self.agent.add_response(
                "get_agent", {"agent": {**details, "agentVersion": "DRAFT"}}, {"agentId": agent_id}
            )
        else:
            self.agent.add_response(
                "get_agent_version",
                {"agentVersion": {**details, "version": version}},
                {"agentId": agent_id, "agentVersion": version},
            )

    def action_groups(self, agent_id: str, version: str, *groups: dict[str, Any]) -> None:
        summaries = [
            {
                "actionGroupId": group["actionGroupName"].upper()[:10],
                "actionGroupName": group["actionGroupName"],
                "actionGroupState": group.get("actionGroupState", "ENABLED"),
                "updatedAt": WHEN,
            }
            for group in groups
        ]
        self.agent.add_response(
            "list_agent_action_groups",
            {"actionGroupSummaries": summaries},
            {"agentId": agent_id, "agentVersion": version},
        )
        for group, summary in zip(groups, summaries, strict=True):
            if summary["actionGroupState"] == "DISABLED":
                continue
            details = {
                "agentId": agent_id,
                "agentVersion": version,
                "actionGroupId": summary["actionGroupId"],
                "actionGroupState": "ENABLED",
                "description": CANARY,
                "createdAt": WHEN,
                "updatedAt": WHEN,
                **group,
            }
            self.agent.add_response(
                "get_agent_action_group",
                {"agentActionGroup": details},
                {
                    "agentId": agent_id,
                    "agentVersion": version,
                    "actionGroupId": summary["actionGroupId"],
                },
            )

    def agent_knowledge_bases(self, agent_id: str, version: str, *bases: str) -> None:
        summaries = [
            {"knowledgeBaseId": base, "knowledgeBaseState": "ENABLED", "updatedAt": WHEN}
            for base in bases
        ]
        self.agent.add_response(
            "list_agent_knowledge_bases",
            {"agentKnowledgeBaseSummaries": summaries},
            {"agentId": agent_id, "agentVersion": version},
        )

    def guardrail(self, identifier: str, version: str, *filters: dict[str, Any]) -> None:
        response: dict[str, Any] = {
            "name": identifier.lower(),
            "guardrailId": identifier,
            "guardrailArn": f"arn:aws:bedrock:{REGION}:{ACCOUNT}:guardrail/{identifier}",
            "version": version,
            "status": "READY",
            "createdAt": WHEN,
            "updatedAt": WHEN,
            "blockedInputMessaging": CANARY,
            "blockedOutputsMessaging": CANARY,
        }
        if filters:
            response["contentPolicy"] = {"filters": list(filters)}
        params = {"guardrailIdentifier": identifier}
        if version != "DRAFT":
            params["guardrailVersion"] = version
        self.bedrock.add_response("get_guardrail", response, params)

    def function(
        self,
        name: str,
        role_name: str,
        policy: dict[str, Any] | None = BEDROCK_INVOKES,
        **policies: Any,
    ) -> None:
        """Queue the configuration of a function and, when roles are read, its policies."""
        arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}"
        self.functions.add_response(
            "get_function_configuration",
            {
                "FunctionName": name,
                "Role": role(role_name),
                "Environment": {"Variables": {"K": CANARY}},
            },
            {"FunctionName": arn},
        )
        if self.iam is not None:
            self.function_policy(name, policy, **policies)

    def function_policy(
        self,
        name: str,
        policy: dict[str, Any] | None = BEDROCK_INVOKES,
        qualified: dict[str, dict[str, Any] | None] | None = None,
        versions: tuple[str, ...] = (),
        page: int = 50,
        fail_at: str | None = None,
        over_limit: bool = False,
    ) -> None:
        """Queue the Lambda calls that reading the policies of one function makes, in order.

        ``qualified`` maps aliases to their policies and ``versions`` names published versions;
        a version without an entry there has no policy. None is no policy: GetPolicy answers
        ResourceNotFoundException, as Lambda does. ListVersionsByFunction answers ``page``
        versions at a time, 50 at most as Lambda does. With ``over_limit`` the collector stops
        after the lists and reads no policy of a version or an alias.
        """
        arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}"
        qualified = qualified or {}
        aliases = [key for key in qualified if key not in versions]
        listed = [
            {
                "FunctionName": name,
                "Version": "$LATEST",
                "Environment": {"Variables": {"K": CANARY}},
            },
            *({"FunctionName": name, "Version": version} for version in versions),
        ]
        pages = [listed[start : start + page] for start in range(0, len(listed), page)]
        calls: list[tuple[str, dict[str, Any] | None, dict[str, Any]]] = [
            ("get_policy", policy, {"FunctionName": arn}),
            (
                "list_aliases",
                {"Aliases": [{"Name": alias, "FunctionVersion": "1"} for alias in aliases]},
                {"FunctionName": arn},
            ),
        ]
        for index, versions_page in enumerate(pages):
            response: dict[str, Any] = {"Versions": versions_page}
            if index + 1 < len(pages):
                response["NextMarker"] = f"marker-{index + 1}"
            params = {"FunctionName": arn, **({"Marker": f"marker-{index}"} if index else {})}
            calls.append(("list_versions_by_function", response, params))
        if not over_limit:
            calls.extend(
                ("get_policy", qualified.get(key), {"FunctionName": arn, "Qualifier": key})
                for key in [*aliases, *versions]
            )
        for method, document, params in calls:
            if method == fail_at:
                self.functions.add_client_error(
                    method,
                    service_error_code="AccessDeniedException",
                    service_message=CANARY,
                    http_status_code=403,
                    expected_params=params,
                )
                return
            if method != "get_policy":
                self.functions.add_response(method, document, params)
            elif document is None:
                self.functions.add_client_error(
                    method,
                    service_error_code="ResourceNotFoundException",
                    service_message="The resource you requested does not exist.",
                    http_status_code=404,
                    expected_params=params,
                )
            else:
                answer = {"Policy": json.dumps(document), "RevisionId": "4a6b-example"}
                self.functions.add_response(method, answer, params)

    # IAM. The service returns policy documents as URL-encoded JSON, which boto3 decodes.

    def role_policies(
        self,
        name: str,
        inline: dict[str, dict[str, Any]] | None = None,
        attached: dict[str, dict[str, Any]] | None = None,
        boundary: bool = False,
        fail_at: str | None = None,
        read: frozenset[str] = frozenset(),
    ) -> None:
        """Queue the IAM calls that reading one role makes, in order, up to a failing call.

        ``read`` names managed policies that an earlier role already read, so they are not asked for
        again.
        """
        inline = inline or {}
        attached = attached or {}
        role_data: dict[str, Any] = {
            "Path": "/",
            "RoleName": name,
            "RoleId": "AROAEXAMPLEEXAMPLE",
            "Arn": role(name),
            "CreateDate": WHEN,
            "AssumeRolePolicyDocument": quote(json.dumps({"Sid": CANARY})),
        }
        if boundary:
            role_data["PermissionsBoundary"] = {
                "PermissionsBoundaryType": "Policy",
                "PermissionsBoundaryArn": f"arn:aws:iam::{ACCOUNT}:policy/{CANARY}",
            }
        calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
            ("get_role", {"Role": role_data}, {"RoleName": name}),
            (
                "list_role_policies",
                {"PolicyNames": list(inline), "IsTruncated": False},
                {"RoleName": name},
            ),
        ]
        for policy_name, document in inline.items():
            calls.append(
                (
                    "get_role_policy",
                    {
                        "RoleName": name,
                        "PolicyName": policy_name,
                        "PolicyDocument": quote(json.dumps(document)),
                    },
                    {"RoleName": name, "PolicyName": policy_name},
                )
            )
        calls.append(
            (
                "list_attached_role_policies",
                {
                    "AttachedPolicies": [
                        {"PolicyName": arn.rsplit("/", 1)[-1], "PolicyArn": arn} for arn in attached
                    ],
                    "IsTruncated": False,
                },
                {"RoleName": name},
            )
        )
        for arn, document in attached.items():
            if arn in read:
                continue
            policy = {"PolicyName": arn.rsplit("/", 1)[-1], "Arn": arn, "DefaultVersionId": "v3"}
            version = {
                "Document": quote(json.dumps(document)),
                "VersionId": "v3",
                "IsDefaultVersion": True,
            }
            calls.append(("get_policy", {"Policy": policy}, {"PolicyArn": arn}))
            calls.append(
                (
                    "get_policy_version",
                    {"PolicyVersion": version},
                    {"PolicyArn": arn, "VersionId": "v3"},
                )
            )
        for method, response, params in calls:
            if method == fail_at:
                self.iam.add_client_error(
                    method,
                    service_error_code="AccessDenied",
                    service_message=CANARY,
                    http_status_code=403,
                    expected_params=params,
                )
                return
            self.iam.add_response(method, response, params)

    def empty(self, *agent_ids: str) -> None:
        """No knowledge bases, and agents with nothing but a role."""
        self.knowledge_bases()
        self.agents(*agent_ids)


PROMPT_FILTER = {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"}


CONTRACT_DOCUMENTS = {
    "type": "S3",
    "s3Configuration": {"bucketArn": "arn:aws:s3:::ContractsBucket"},
}
MARKET_NEWS = {
    "type": "WEB",
    "webConfiguration": {
        "sourceConfiguration": {
            "urlConfiguration": {"seedUrls": [{"url": "https://news.example.com/fleet?source=x"}]}
        }
    },
}


def example_account(
    contracts: dict[str, Any] = CONTRACT_DOCUMENTS, news: dict[str, Any] = MARKET_NEWS
) -> Account:
    """The account in which the example template would have been deployed."""
    account = Account()
    account.knowledge_bases("ContractsIndex")
    account.data_sources("ContractsIndex", ("ContractDocuments", contracts), ("MarketNews", news))
    account.agents("CreditAssistant", "ReportAssistant")

    account.aliases("CreditAssistant", "1")
    account.details(
        "CreditAssistant",
        "1",
        agentName="credit-assistant",
        foundationModel="anthropic.claude-example-v1",
        guardrailConfiguration={"guardrailIdentifier": "InputGuardrail", "guardrailVersion": "1"},
    )
    account.guardrail("InputGuardrail", "1", PROMPT_FILTER)
    account.action_groups(
        "CreditAssistant",
        "1",
        {
            "actionGroupName": "contracts",
            "actionGroupExecutor": {"lambda": lambda_arn("contracts")},
            "functionSchema": {
                "functions": [
                    {"name": "lookup_contract", "requireConfirmation": "DISABLED"},
                    {"name": "update_credit_terms", "requireConfirmation": "ENABLED"},
                ]
            },
        },
        {"actionGroupName": "ask-user", "parentActionSignature": "AMAZON.UserInput"},
    )
    account.function("contracts", "ContractToolRole")
    account.agent_knowledge_bases("CreditAssistant", "1", "ContractsIndex")

    account.aliases("ReportAssistant")
    account.details(
        "ReportAssistant",
        agentName="ReportAssistant",
        foundationModel="anthropic.claude-example-v1",
    )
    account.action_groups(
        "ReportAssistant",
        "DRAFT",
        {"actionGroupName": "analysis", "parentActionSignature": "AMAZON.CodeInterpreter"},
        {
            "actionGroupName": "send-report",
            "actionGroupExecutor": {"customControl": "RETURN_CONTROL"},
            "functionSchema": {"functions": [{"name": "send_email", "description": CANARY}]},
            "apiSchema": {"payload": CANARY},
        },
    )
    account.agent_knowledge_bases("ReportAssistant", "DRAFT", "ContractsIndex")
    return account


def tool(snapshot: Snapshot, tool_id: str) -> Tool:
    node = next(item for item in snapshot.nodes if item.id == tool_id)
    assert isinstance(node, Tool)
    return node


def origins(snapshot: Snapshot) -> dict[str, ToolOrigin | None]:
    return {node.id: node.origin for node in snapshot.nodes if isinstance(node, Tool)}


def scopes(snapshot: Snapshot) -> dict[str, str]:
    return {gap.scope: gap.reason for gap in snapshot.gaps}


# The example


def shape(snapshot: Snapshot, application: str) -> tuple[set[Any], set[Any], set[str]]:
    """Resources, relationships and gap scopes, without names, provenance and the source."""

    def rename(node_id: str) -> str:
        # The template has no regions, so its ids are compared without the region of the account.
        return "app" if node_id == application else node_id.replace(f"{REGION}/", "")

    nodes = {(rename(node.id), node.kind) for node in snapshot.nodes}
    edges = {
        (rename(edge.source), rename(edge.target), edge.kind, edge.approval)
        for edge in snapshot.edges
    }
    # Model invocation logging and GuardDuty belong to the account and region: the account reads
    # them, and the example template does not declare them (deployment-settings-collectors.md).
    gaps = {
        gap.scope.replace(f"{REGION}/", "")
        for gap in snapshot.gaps
        if not gap.scope.endswith((".request_logging", ".threat_protection"))
    }
    return nodes, edges, gaps


def test_account_gives_the_same_application_as_the_template() -> None:
    from_account = example_account().collect()
    from_template = CloudFormationCollector(EXAMPLE / "template.yaml", WHEN).collect()
    account_shape = shape(from_account, f"app/bedrock-{REGION}")
    template_shape = shape(from_template, "app/template")
    # The template names roles and buckets by their logical ids, the account by their names.
    # The example uses the same words for both, so the two shapes are equal.
    assert account_shape == template_shape
    assert origins(from_template) == {
        "tool/CreditAssistant/contracts": ToolOrigin.APPLICATION,
        "tool/ReportAssistant/analysis": ToolOrigin.PLATFORM,
        "tool/ReportAssistant/send-report": ToolOrigin.APPLICATION,
    }
    assert origins(from_account) == {
        "tool/eu-central-1/CreditAssistant/contracts": ToolOrigin.APPLICATION,
        "tool/eu-central-1/ReportAssistant/analysis": ToolOrigin.PLATFORM,
        "tool/eu-central-1/ReportAssistant/send-report": ToolOrigin.APPLICATION,
    }
    assert from_account.source == f"bedrock:{REGION}"
    assert all(node.provenance is Provenance.OBSERVED for node in from_account.nodes)
    assert all(edge.provenance is Provenance.OBSERVED for edge in from_account.edges)


def test_values_from_the_account_are_mapped() -> None:
    snapshot = example_account().collect()
    credit = next(
        item for item in snapshot.nodes if item.id == "model/eu-central-1/CreditAssistant"
    )
    report = next(
        item for item in snapshot.nodes if item.id == "model/eu-central-1/ReportAssistant"
    )
    assert isinstance(credit, ModelDeployment) and credit.prompt_attack_filter is True
    assert isinstance(report, ModelDeployment) and report.prompt_attack_filter is False
    invoke = {
        edge.target: edge.approval for edge in snapshot.edges if edge.kind is EdgeKind.CAN_INVOKE
    }
    assert invoke["tool/eu-central-1/CreditAssistant/contracts"] is Approval.SOME_CALLS
    assert (
        tool(snapshot, "tool/eu-central-1/ReportAssistant/analysis").effect
        is ToolEffect.CODE_EXECUTION
    )
    assert scopes(snapshot)["tool/eu-central-1/ReportAssistant/send-report.identity"] == (
        bedrock.APPLICATION_RUNS_CALLS
    )


def test_dropped_fields_and_account_ids_never_reach_the_snapshot() -> None:
    content = example_account().collect().model_dump_json()
    assert CANARY not in content
    assert ACCOUNT not in content
    assert "source=x" not in content


# Managed knowledge bases


def connector(parameters: dict[str, Any]) -> dict[str, Any]:
    """The configuration of a data source of a managed knowledge base."""
    return {
        "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
        "managedKnowledgeBaseConnectorConfiguration": {
            "connectorParameters": {"version": "1", **parameters},
            "deletionProtectionConfiguration": {"deletionProtectionStatus": "ENABLED"},
            "syncSchedule": {"weekly": {"dayOfWeek": "MONDAY"}},
        },
    }


def managed_source(parameters: dict[str, Any]) -> Snapshot:
    account = Account()
    account.knowledge_bases("Index")
    account.data_sources("Index", ("Source", connector(parameters)))
    account.agents()
    return account.collect()


def content_of(snapshot: Snapshot) -> list[Any]:
    """What the knowledge base Index ingests."""
    ingested = {
        edge.target
        for edge in snapshot.edges
        if edge.kind is EdgeKind.INGESTS and edge.source == f"index/{REGION}/Index"
    }
    return [node for node in snapshot.nodes if node.id in ingested]


def test_managed_connectors_map_like_the_classic_data_sources_of_the_example() -> None:
    managed = example_account(
        contracts=connector(
            {
                "type": "S3",
                "connectionConfiguration": {
                    "bucketName": "ContractsBucket",
                    "bucketOwnerAccountId": ACCOUNT,
                },
            }
        ),
        news=connector(
            {
                "type": "WEB",
                "connectionConfiguration": {
                    "seedUrls": ["https://news.example.com/fleet?source=x"],
                    "authType": "NO_AUTH",
                },
            }
        ),
    ).collect()
    assert managed == example_account().collect()


WEB_CONNECTION = {
    "seedUrls": ["https://news.example.com/fleet", "https://blog.example.org/"],
    "authType": "NO_AUTH",
}


def web_input(hosts: str) -> ExternalInput:
    return ExternalInput(
        id=f"input/{REGION}/Source",
        name=f"web: {hosts}",
        trust=Trust.UNTRUSTED,
        provenance=Provenance.OBSERVED,
    )


@pytest.mark.parametrize(
    ("parameters", "expected"),
    [
        pytest.param(
            {"type": "WEB", "connectionConfiguration": WEB_CONNECTION},
            web_input("blog.example.org, news.example.com"),
            id="WEB",
        ),
        pytest.param(
            {"type": "WEB_CRAWLER", "connectionConfiguration": WEB_CONNECTION},
            web_input("blog.example.org, news.example.com"),
            id="WEB_CRAWLER",
        ),
        pytest.param(
            {
                "type": "WEB",
                "connectionConfiguration": {
                    "siteMapUrls": ["https://docs.example.com/sitemap.xml"],
                    "authType": "BASIC_AUTH",
                },
            },
            web_input("docs.example.com"),
            id="WEB-sitemap",
        ),
        pytest.param(
            {"type": "S3", "connectionConfiguration": {"bucketName": "handbook"}},
            DataStore(id="store/handbook", name="handbook", provenance=Provenance.OBSERVED),
            id="S3",
        ),
        *(
            pytest.param(
                {"type": connector_type, "connectionConfiguration": {}},
                ExternalInput(
                    id=f"input/{REGION}/Source",
                    name=f"{name}: source",
                    provenance=Provenance.OBSERVED,
                ),
                id=connector_type,
            )
            for connector_type, name in [
                ("CONFLUENCE", "confluence"),
                ("SHAREPOINT", "sharepoint"),
                ("SALESFORCE", "salesforce"),
                ("ONEDRIVE", "onedrive"),
                ("GOOGLEDRIVE", "google drive"),
                ("GOOGLE_DRIVE", "google drive"),
            ]
        ),
    ],
)
def test_a_managed_connector_maps_by_its_type(parameters: dict[str, Any], expected: Any) -> None:
    snapshot = managed_source(parameters)
    assert content_of(snapshot) == [expected]
    assert f"index/{REGION}/Index.content" not in scopes(snapshot)


@pytest.mark.parametrize(
    "parameters",
    [
        {"type": "BOX", "connectionConfiguration": {}},
        {"type": "ZENDESK", "connectionConfiguration": {}},
        {"type": "CUSTOM"},
        {"type": "web"},
        {"connectionConfiguration": {"seedUrls": ["https://news.example.com/"]}},
        {"type": ["WEB"]},
    ],
)
def test_a_managed_connector_of_another_or_no_type_is_a_gap(parameters: dict[str, Any]) -> None:
    snapshot = managed_source(parameters)
    assert content_of(snapshot) == []
    assert scopes(snapshot)[f"index/{REGION}/Index.content"] == bedrock.UNKNOWN_SOURCE_TYPE


def test_managed_data_source_without_connector_parameters_is_a_gap() -> None:
    account = Account()
    account.knowledge_bases("Index")
    account.data_sources(
        "Index",
        (
            "Source",
            {
                "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
                "managedKnowledgeBaseConnectorConfiguration": {},
            },
        ),
    )
    account.agents()
    snapshot = account.collect()
    assert content_of(snapshot) == []
    assert scopes(snapshot)[f"index/{REGION}/Index.content"] == bedrock.UNKNOWN_SOURCE_TYPE


def test_connector_parameters_never_reach_the_snapshot() -> None:
    secret = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{CANARY}"
    filters = {"inclusionPatterns": [CANARY], "exclusionPatterns": [f".*{CANARY}.*"]}
    sources = [
        (
            "Web",
            {
                "type": "WEB",
                "connectionConfiguration": {
                    "seedUrls": [f"https://news.example.com/{CANARY}?token={CANARY}"],
                    "siteMapUrls": [f"https://user:{CANARY}@docs.example.com/map.xml"],
                    "authType": "FORM",
                    "secretArn": secret,
                    "vpcConfiguration": {"vpcConfigurationId": CANARY},
                },
                "crawlConfiguration": {"crawlDepth": 3, "syncScope": "SUB_DOMAINS"},
                "filterConfiguration": filters,
            },
        ),
        (
            "Bucket",
            {
                "type": "S3",
                "connectionConfiguration": {
                    "bucketName": "handbook",
                    "bucketOwnerAccountId": ACCOUNT,
                },
                "filterConfiguration": {"inclusionPrefixes": [f"{CANARY}/"], **filters},
                "metadataFilesPrefix": CANARY,
                "aclConfiguration": {"globalAccessControlListS3Uri": f"s3://handbook/{CANARY}"},
            },
        ),
        (
            "Sites",
            {
                "type": "SHAREPOINT",
                "connectionConfiguration": {
                    "siteUrls": [f"https://example.sharepoint.com/sites/{CANARY}"],
                    "tenantId": CANARY,
                    "secretArn": secret,
                },
                "filterConfiguration": filters,
            },
        ),
    ]
    account = Account()
    account.knowledge_bases("Index")
    account.data_sources("Index", *((key, connector(value)) for key, value in sources))
    account.agents()
    snapshot = account.collect()
    content = snapshot.model_dump_json()
    assert CANARY not in content
    assert ACCOUNT not in content
    assert {node.name for node in content_of(snapshot)} == {
        "web: docs.example.com, news.example.com",
        "handbook",
        "sharepoint: sites",
    }


# Versions


def test_newest_served_version_is_collected_with_a_gap() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper", "2", "10")
    account.details("Helper", "10")
    account.action_groups("Helper", "10")
    account.agent_knowledge_bases("Helper", "10")
    snapshot = account.collect()
    assert scopes(snapshot)["agent/eu-central-1/Helper.versions"] == SEVERAL_VERSIONS


def test_draft_is_collected_when_only_the_test_alias_exists() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    assert "agent/eu-central-1/Helper.versions" not in scopes(snapshot)
    assert ("agent/eu-central-1/Helper", "identity/AgentRole") in {
        (edge.source, edge.target) for edge in snapshot.edges if edge.kind is EdgeKind.RUNS_AS
    }


# Memory. Intent: docs/specs/mcp-delegation-memory.md item 8, as for templates.


@pytest.mark.parametrize("version", ["DRAFT", "4"])
def test_session_summaries_of_the_served_version_are_memory(version: str) -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper", *([] if version == "DRAFT" else [version]))
    account.details(
        "Helper",
        version,
        memoryConfiguration={
            "enabledMemoryTypes": ["SESSION_SUMMARY"],
            "storageDays": 30,
            "sessionSummaryConfiguration": {"maxRecentSessions": 5},
        },
    )
    account.action_groups("Helper", version)
    account.agent_knowledge_bases("Helper", version)
    snapshot = account.collect()
    agent_id, memory_id = "agent/eu-central-1/Helper", "memory/eu-central-1/Helper"
    memory = next(item for item in snapshot.nodes if item.id == memory_id)
    assert isinstance(memory, AgentMemory)
    assert (memory.retention_limited, memory.scope) == (True, None)
    assert {
        (edge.source, edge.kind, edge.target)
        for edge in snapshot.edges
        if edge.kind in (EdgeKind.READS_MEMORY, EdgeKind.WRITES_MEMORY)
    } == {
        (agent_id, EdgeKind.READS_MEMORY, memory_id),
        (agent_id, EdgeKind.WRITES_MEMORY, memory_id),
    }
    assert all(item.provenance is Provenance.OBSERVED for item in (memory, *snapshot.edges))
    assert scopes(snapshot)[f"{memory_id}.scope"] == bedrock.MEMORY_ID
    assert f"{agent_id}.reads_memory" not in scopes(snapshot)


def test_agent_without_memory_configuration_has_no_memory() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    assert not any(isinstance(item, AgentMemory) for item in snapshot.nodes)
    assert not any("memory" in scope for scope in scopes(snapshot))


# Signatures


def helper_with(group: dict[str, Any]) -> Snapshot:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups("Helper", "DRAFT", {"actionGroupName": "act", **group})
    account.agent_knowledge_bases("Helper", "DRAFT")
    return account.collect()


@pytest.mark.parametrize(
    ("signature", "effect"),
    [
        ("ANTHROPIC.Bash", ToolEffect.CODE_EXECUTION),
        ("ANTHROPIC.Computer", ToolEffect.CODE_EXECUTION),
        ("ANTHROPIC.TextEditor", ToolEffect.WRITE),
        ("AMAZON.CodeInterpreter", ToolEffect.CODE_EXECUTION),
    ],
)
def test_built_in_action_groups_have_an_effect(signature: str, effect: ToolEffect) -> None:
    group: dict[str, Any] = {"parentActionSignature": signature}
    if signature.startswith("ANTHROPIC."):
        group["actionGroupExecutor"] = {"customControl": "RETURN_CONTROL"}
    built_in = tool(helper_with(group), "tool/eu-central-1/Helper/act")
    assert built_in.effect is effect
    assert built_in.origin is ToolOrigin.PLATFORM


def test_unknown_built_in_action_group_is_a_gap() -> None:
    snapshot = helper_with({"parentActionSignature": "AMAZON.UserInput"})
    assert not any(edge.kind is EdgeKind.CAN_INVOKE for edge in snapshot.edges)


def test_disabled_action_group_adds_no_tool() -> None:
    snapshot = helper_with({"actionGroupState": "DISABLED"})
    assert not any(edge.kind is EdgeKind.CAN_INVOKE for edge in snapshot.edges)


# Failures


def test_denied_call_becomes_a_gap_with_its_reason() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.agent.add_client_error(
        "list_agent_action_groups",
        service_error_code="AccessDeniedException",
        service_message=CANARY,
        expected_params={"agentId": "Helper", "agentVersion": "DRAFT"},
    )
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    reason = scopes(snapshot)["agent/eu-central-1/Helper.tools"]
    assert reason == "ListAgentActionGroups failed: AccessDeniedException"
    assert CANARY not in snapshot.model_dump_json()


def test_function_in_another_account_is_an_identity_gap() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups(
        "Helper",
        "DRAFT",
        {"actionGroupName": "act", "actionGroupExecutor": {"lambda": lambda_arn("other")}},
    )
    account.functions.add_client_error(
        "get_function_configuration",
        service_error_code="AccessDeniedException",
        expected_params={"FunctionName": lambda_arn("other")},
    )
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    gaps = scopes(snapshot)
    failure = "GetFunctionConfiguration failed: AccessDeniedException"
    assert gaps["tool/eu-central-1/Helper/act.identity"] == failure
    assert gaps["tool/eu-central-1/Helper/act.origin"] == failure
    assert tool(snapshot, "tool/eu-central-1/Helper/act").origin is None


def test_function_that_another_account_owns_has_an_unknown_origin() -> None:
    other = f"arn:aws:lambda:{REGION}:210987654321:function:other"
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups(
        "Helper",
        "DRAFT",
        {"actionGroupName": "act", "actionGroupExecutor": {"lambda": other}},
    )
    account.functions.add_response(
        "get_function_configuration",
        {"FunctionName": "other", "Role": role("OtherRole")},
        {"FunctionName": other},
    )
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    assert tool(snapshot, "tool/eu-central-1/Helper/act").origin is None
    assert scopes(snapshot)["tool/eu-central-1/Helper/act.origin"] == bedrock.OTHER_ACCOUNT
    assert ("tool/eu-central-1/Helper/act", "identity/OtherRole") in {
        (edge.source, edge.target) for edge in snapshot.edges if edge.kind is EdgeKind.RUNS_AS
    }
    assert "210987654321" not in snapshot.model_dump_json()


def test_guardrail_that_cannot_be_read_is_unknown() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", guardrailConfiguration={"guardrailIdentifier": "Rail"})
    account.bedrock.add_client_error(
        "get_guardrail",
        service_error_code="AccessDeniedException",
        expected_params={"guardrailIdentifier": "Rail"},
    )
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")
    snapshot = account.collect()
    model = next(item for item in snapshot.nodes if item.id == "model/eu-central-1/Helper")
    assert isinstance(model, ModelDeployment) and model.prompt_attack_filter is None
    assert (
        scopes(snapshot)["agent/eu-central-1/Helper.guardrail"]
        == "GetGuardrail failed: AccessDeniedException"
    )


def test_agent_that_cannot_be_read_is_a_gap() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.agent.add_client_error(
        "get_agent",
        service_error_code="ResourceNotFoundException",
        expected_params={"agentId": "Helper"},
    )
    snapshot = account.collect()
    assert scopes(snapshot) == {
        "agent/eu-central-1/Helper": "GetAgent failed: ResourceNotFoundException"
    }


def test_invalid_credentials_stop_the_collection() -> None:
    account = Account()
    account.agent.add_client_error(
        "list_knowledge_bases", service_error_code="UnrecognizedClientException"
    )
    with pytest.raises(CollectionError, match="ListKnowledgeBases: UnrecognizedClientException"):
        account.collect()


def test_missing_credentials_stop_the_collection() -> None:
    class NoCredentials:
        def __getattr__(self, name: str) -> Any:
            def fail(**_: Any) -> None:
                raise NoCredentialsError()

            return fail

    clients = Clients(
        agent=NoCredentials(),
        bedrock=NoCredentials(),
        functions=NoCredentials(),
        agentcore=NoCredentials(),
        cloudtrail=NoCredentials(),
        guardduty=NoCredentials(),
    )
    with pytest.raises(CollectionError, match="ListKnowledgeBases: NoCredentialsError"):
        BedrockAccountCollector([REGION], clients={REGION: clients}).collect()


def test_resources_beyond_the_limit_become_a_gap() -> None:
    account = Account()
    account.knowledge_bases("First")
    account.data_sources("First")
    account.agents("Helper")
    snapshot = account.collect(max_resources=1)
    assert scopes(snapshot)["region.limit"] == OVER_LIMIT
    assert not any(node.id == "agent/eu-central-1/Helper" for node in snapshot.nodes)


def test_paginated_lists_are_read_to_the_end() -> None:
    account = Account()
    first = {"knowledgeBaseId": "First", "name": "first", "status": "ACTIVE", "updatedAt": WHEN}
    second = {**first, "knowledgeBaseId": "Second", "name": "second"}
    account.agent.add_response(
        "list_knowledge_bases", {"knowledgeBaseSummaries": [first], "nextToken": "page-2"}, {}
    )
    account.agent.add_response(
        "list_knowledge_bases", {"knowledgeBaseSummaries": [second]}, {"nextToken": "page-2"}
    )
    account.data_sources("First")
    account.data_sources("Second")
    account.agents()
    snapshot = account.collect()
    assert {"index/eu-central-1/First", "index/eu-central-1/Second"} <= {
        node.id for node in snapshot.nodes
    }


@pytest.fixture
def without_boto3(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    real_import = builtins.__import__

    def refuse(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "boto3" or name.startswith("botocore"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    yield


@pytest.mark.usefixtures("without_boto3")
def test_without_boto3_the_collector_says_how_to_install_it() -> None:
    with pytest.raises(CollectionError) as error:
        BedrockAccountCollector([REGION]).collect()
    assert str(error.value) == INSTALL_HINT


# Several regions

OTHER = "us-east-1"


def two_regions(first: Account, second: Account, max_resources: int = 500) -> Snapshot:
    for account in (first, second):
        if not account.has_agentcore:
            account.no_agentcore()
    first.finish()
    second.finish()
    stubs = first.stubs() + second.stubs()
    for stub in stubs:
        stub.activate()
    try:
        snapshot = BedrockAccountCollector(
            [second.region, first.region, first.region],
            clients={first.region: first.clients, second.region: second.clients},
            collected_at=WHEN,
            max_resources=max_resources,
        ).collect()
        for stub in stubs:
            stub.assert_no_pending_responses()
    finally:
        for stub in stubs:
            stub.deactivate()
    return snapshot


def helper_account(region: str) -> Account:
    account = Account(region)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper")
    account.action_groups(
        "Helper", "DRAFT", {"actionGroupName": "act", "parentActionSignature": "ANTHROPIC.Bash"}
    )
    account.agent_knowledge_bases("Helper", "DRAFT")
    return account


def test_same_agent_id_in_two_regions_gives_two_resources() -> None:
    snapshot = two_regions(helper_account(REGION), helper_account(OTHER))
    ids = {node.id for node in snapshot.nodes}
    assert {
        f"agent/{REGION}/Helper",
        f"agent/{OTHER}/Helper",
        f"model/{REGION}/Helper",
        f"model/{OTHER}/Helper",
        f"tool/{REGION}/Helper/act",
        f"tool/{OTHER}/Helper/act",
    } <= ids
    assert snapshot.source == f"bedrock:{REGION},{OTHER}"
    assert f"app/bedrock-{REGION}+{OTHER}" in ids


def test_region_that_is_denied_is_a_gap_and_the_others_are_collected() -> None:
    denied = Account(OTHER)
    denied.agent.add_client_error("list_knowledge_bases", service_error_code="AccessDenied")
    denied.agent.add_client_error("list_agents", service_error_code="AccessDeniedException")
    snapshot = two_regions(helper_account(REGION), denied)
    gaps = scopes(snapshot)
    assert gaps[f"region/{OTHER}.knowledge_bases"] == "ListKnowledgeBases failed: AccessDenied"
    assert gaps[f"region/{OTHER}.agents"] == "ListAgents failed: AccessDeniedException"
    assert any(node.id == f"agent/{REGION}/Helper" for node in snapshot.nodes)
    assert not any(OTHER in node.id for node in snapshot.nodes if node.kind == "agent")


def test_region_that_is_not_enabled_is_a_gap_and_the_others_are_collected() -> None:
    disabled = Account(OTHER)
    # The region stops at its first call, so AgentCore is never asked.
    disabled.has_agentcore = True
    disabled.agent.add_client_error(
        "list_knowledge_bases", service_error_code="UnrecognizedClientException"
    )
    snapshot = two_regions(helper_account(REGION), disabled)
    assert scopes(snapshot)[f"region/{OTHER}.collected"] == (
        "ListKnowledgeBases: UnrecognizedClientException"
    )
    assert any(node.id == f"agent/{REGION}/Helper" for node in snapshot.nodes)


def test_every_region_failing_stops_the_collection() -> None:
    first, second = Account(REGION), Account(OTHER)
    for account in (first, second):
        account.agent.add_client_error(
            "list_knowledge_bases", service_error_code="UnrecognizedClientException"
        )
    with pytest.raises(CollectionError, match="ListKnowledgeBases: UnrecognizedClientException"):
        two_regions(first, second)


def test_the_limit_counts_all_regions_together() -> None:
    first, second = Account(REGION), Account(OTHER)
    first.knowledge_bases("First")
    first.data_sources("First")
    first.agents()
    # The regions are read in sorted order, so the limit is spent before the second one.
    second.knowledge_bases("Second")
    second.agents()
    snapshot = two_regions(first, second, max_resources=1)
    indexes = {node.id for node in snapshot.nodes if node.id.startswith("index/")}
    assert indexes == {f"index/{REGION}/First"}
    assert scopes(snapshot)["region.limit"] == OVER_LIMIT


def test_region_with_a_longer_partition_prefix_is_accepted() -> None:
    BedrockAccountCollector(["eusc-de-east-1"])


@pytest.mark.parametrize("region", ["", "EU-central-1", "eu_central_1", "eu-central-1/../x", "x"])
def test_region_name_must_have_the_shape_of_a_region(region: str) -> None:
    with pytest.raises(CollectionError) as error:
        BedrockAccountCollector([region])
    assert region not in str(error.value) or region == ""


# Audit logging
#
# docs/specs/aws-logging.md says when an agent counts as logged. Every case below answers for one
# agent in a region where only the stated part of the logging configuration differs.

ALIAS_PREFIX = f"arn:aws:bedrock:{REGION}:{ACCOUNT}:agent-alias/Helper/"
OTHER_ACCOUNT_TRAIL = f"arn:aws:cloudtrail:{REGION}:210987654321:trail/org"


def denied(code: str = "AccessDeniedException") -> dict[str, str]:
    return {"service_error_code": code}


def selector(*fields: dict[str, Any]) -> list[dict[str, Any]]:
    base = [
        {"Field": "eventCategory", "Equals": ["Data"]},
        {"Field": "resources.type", "Equals": ["AWS::Bedrock::AgentAlias"]},
    ]
    return [{"Name": "s", "FieldSelectors": [*base, *fields]}]


def logging_of(
    model: Callable[[Account], None],
    trails: Callable[[Account], None] | None = None,
    stores: tuple[str, ...] | None = None,
) -> tuple[bool | None, str | None, Snapshot]:
    """Collect one agent. ``stores`` queues the answer of ListEventDataStores, which the collector
    reads only when no trail settles the answer."""
    account = helper_account(REGION)
    model(account)
    if trails:
        trails(account)
    if stores is not None:
        account.stores(*stores)
    snapshot = account.collect()
    agent = next(node for node in snapshot.nodes if isinstance(node, Agent))
    return (
        agent.audit_logging,
        scopes(snapshot).get(f"agent/{REGION}/Helper.audit_logging"),
        snapshot,
    )


def with_trail(
    advanced: list[dict[str, Any]] | None, logging: bool | None = True
) -> Callable[[Account], None]:
    def queue(account: Account) -> None:
        account.trails([trail()])
        account.selectors(TRAIL_ARN, advanced)
        if logging is not None:
            account.status(TRAIL_ARN, logging)

    return queue


def logged(account: Account) -> None:
    account.model_logging(True)


def no_configuration(account: Account) -> None:
    account.model_logging_off()


def text_delivery_off(account: Account) -> None:
    account.model_logging(False)


def no_destination(account: Account) -> None:
    account.model_logging(True, destination=False)


def no_trail(account: Account) -> None:
    account.trails([])


def foreign_trail(account: Account) -> None:
    account.trails([trail(OTHER_ACCOUNT_TRAIL)])


def elsewhere(account: Account) -> None:
    account.trails([trail(multi=False, home="us-east-1")])


def test_model_invocation_logging_and_a_covering_trail_make_the_agent_logged() -> None:
    value, gap, _ = logging_of(logged)
    assert value is True and gap is None


@pytest.mark.parametrize(
    "model",
    [
        pytest.param(no_configuration, id="no configuration"),
        pytest.param(text_delivery_off, id="text delivery off"),
        pytest.param(no_destination, id="no destination"),
    ],
)
def test_model_invocation_logging_that_is_off_makes_the_agent_not_logged(
    model: Callable[[Account], None],
) -> None:
    value, gap, _ = logging_of(model)
    assert value is False and gap is None


def test_model_logging_that_does_not_say_whether_text_is_delivered_is_unknown() -> None:
    value, gap, _ = logging_of(lambda account: account.model_logging(None))
    assert value is None and gap == "the logging configuration does not say"


def test_model_logging_that_is_denied_is_unknown_and_the_gap_names_the_call() -> None:
    def deny(account: Account) -> None:
        account.model_queued = True
        account.bedrock.add_client_error("get_model_invocation_logging_configuration", **denied())

    value, gap, snapshot = logging_of(deny)
    assert value is None
    assert gap == "GetModelInvocationLoggingConfiguration failed: AccessDeniedException"
    assert scopes(snapshot)[f"region/{REGION}.model_logging"] == gap


@pytest.mark.parametrize(
    ("trails", "expected"),
    [
        pytest.param(with_trail(COVERING), True, id="selector for all agent aliases"),
        pytest.param(
            with_trail(selector({"Field": "resources.ARN", "StartsWith": ["arn:aws:bedrock:"]})),
            True,
            id="prefix of every alias",
        ),
        pytest.param(
            with_trail(selector({"Field": "eventName", "Equals": ["InvokeAgent"]})),
            True,
            id="InvokeAgent only",
        ),
        pytest.param(
            with_trail(selector({"Field": "resources.ARN", "StartsWith": [ALIAS_PREFIX]})),
            True,
            id="every alias of this agent",
        ),
        pytest.param(with_trail(COVERING, logging=False), False, id="trail not logging"),
        pytest.param(with_trail(None, None), False, id="basic selectors only"),
        pytest.param(
            with_trail(
                [
                    {
                        "Name": "s",
                        "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
                    }
                ],
                None,
            ),
            False,
            id="management events only",
        ),
        pytest.param(
            with_trail(
                [
                    {
                        "Name": "s",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                        ],
                    }
                ],
                None,
            ),
            False,
            id="another resource type",
        ),
        pytest.param(
            with_trail(
                selector(
                    {
                        "Field": "resources.ARN",
                        "StartsWith": [ALIAS_PREFIX.replace("Helper", "Other")],
                    }
                ),
                None,
            ),
            False,
            id="aliases of another agent",
        ),
        pytest.param(
            with_trail(selector({"Field": "eventName", "Equals": ["GetAgentMemory"]}), None),
            False,
            id="another event",
        ),
        pytest.param(no_trail, False, id="no trail"),
        pytest.param(
            elsewhere,
            False,
            id="single-region trail of another region",
        ),
    ],
)
def test_trail_that_covers_the_agent_decides_between_logged_and_not_logged(
    trails: Callable[[Account], None], expected: bool
) -> None:
    value, gap, _ = logging_of(logged, trails, stores=None if expected else ())
    assert value is expected and gap is None


@pytest.mark.parametrize(
    ("trails", "reason"),
    [
        pytest.param(
            with_trail(selector({"Field": "readOnly", "Equals": ["false"]}), logging=None),
            "a CloudTrail trail has event selectors that may exclude this agent",
            id="read-only filter",
        ),
        pytest.param(
            with_trail(selector({"Field": "resources.ARN", "EndsWith": ["/LIVEALIAS0"]}), None),
            "a CloudTrail trail has event selectors that may exclude this agent",
            id="alias suffix",
        ),
        pytest.param(
            with_trail(selector({"Field": "resources.ARN", "NotStartsWith": ["arn:aws:x"]}), None),
            "a CloudTrail trail has event selectors that may exclude this agent",
            id="negated alias filter",
        ),
        pytest.param(
            with_trail(
                selector({"Field": "resources.ARN", "StartsWith": [ALIAS_PREFIX + "LIVE"]}), None
            ),
            "a CloudTrail trail has event selectors that may exclude this agent",
            id="only some aliases",
        ),
        pytest.param(
            with_trail(selector({"Field": "eventName", "NotEquals": ["GetAgentMemory"]}), None),
            "a CloudTrail trail has event selectors that may exclude this agent",
            id="negated event filter",
        ),
        pytest.param(
            foreign_trail,
            "a CloudTrail trail belongs to another account and was not read",
            id="trail of another account",
        ),
    ],
)
def test_trail_that_may_exclude_the_agent_keeps_it_unknown(
    trails: Callable[[Account], None], reason: str
) -> None:
    value, gap, _ = logging_of(logged, trails)
    assert value is None and gap == reason


def test_a_covering_trail_of_the_account_outweighs_a_trail_of_another_account() -> None:
    def queue(account: Account) -> None:
        account.trails([trail(OTHER_ACCOUNT_TRAIL), trail()])
        account.selectors(TRAIL_ARN, COVERING)
        account.status(TRAIL_ARN, True)

    value, gap, _ = logging_of(logged, queue)
    assert value is True and gap is None


def test_a_trail_that_may_exclude_does_not_hide_a_covering_trail() -> None:
    second = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/second"

    def queue(account: Account) -> None:
        account.trails([trail(), trail(second)])
        account.selectors(TRAIL_ARN, selector({"Field": "readOnly", "Equals": ["false"]}))
        account.selectors(second, COVERING)
        account.status(second, True)

    value, gap, _ = logging_of(logged, queue)
    assert value is True and gap is None


def test_a_stopped_trail_does_not_hide_a_trail_of_another_account() -> None:
    def queue(account: Account) -> None:
        account.trails([trail(), trail(OTHER_ACCOUNT_TRAIL)])
        account.selectors(TRAIL_ARN, COVERING)
        account.status(TRAIL_ARN, False)

    value, gap, _ = logging_of(logged, queue)
    assert value is None and gap is not None


@pytest.mark.parametrize("call", ["describe_trails", "get_event_selectors", "get_trail_status"])
def test_a_denied_trail_call_is_unknown_and_the_gap_names_the_call(call: str) -> None:
    operation = "".join(part.capitalize() for part in call.split("_"))
    scope = {
        "describe_trails": "trails",
        "get_event_selectors": "trail_selectors",
        "get_trail_status": "trail_status",
    }[call]

    def deny(account: Account) -> None:
        account.trails_queued = True
        if call == "describe_trails":
            account.cloudtrail.add_client_error(call, **denied())
            return
        account.trails([trail()])
        if call == "get_event_selectors":
            account.cloudtrail.add_client_error(call, **denied())
            return
        account.selectors(TRAIL_ARN, COVERING)
        account.cloudtrail.add_client_error(call, **denied())

    value, gap, snapshot = logging_of(logged, deny)
    assert value is None
    assert gap == f"{operation} failed: AccessDeniedException"
    assert scopes(snapshot)[f"region/{REGION}.{scope}"] == gap


def test_logging_that_is_off_is_not_logged_even_if_the_other_part_is_denied() -> None:
    def deny(account: Account) -> None:
        account.trails_queued = True
        account.cloudtrail.add_client_error("describe_trails", **denied())

    assert logging_of(no_configuration, deny)[0] is False


def test_a_missing_trail_is_not_logged_even_if_model_logging_is_denied() -> None:
    def deny(account: Account) -> None:
        account.model_queued = True
        account.bedrock.add_client_error("get_model_invocation_logging_configuration", **denied())

    value, gap, _ = logging_of(deny, no_trail, stores=())
    assert value is False and gap is None


def test_a_denied_model_call_with_a_covering_trail_is_unknown() -> None:
    def deny(account: Account) -> None:
        account.model_queued = True
        account.bedrock.add_client_error("get_model_invocation_logging_configuration", **denied())

    assert logging_of(deny)[0] is None


def deny_describe(account: Account) -> None:
    account.trails_queued = True
    account.cloudtrail.add_client_error("describe_trails", **denied())


def deny_selectors(account: Account) -> None:
    account.trails([trail()])
    account.cloudtrail.add_client_error("get_event_selectors", **denied())


def deny_status(account: Account) -> None:
    account.trails([trail()])
    account.selectors(TRAIL_ARN, COVERING)
    account.cloudtrail.add_client_error("get_trail_status", **denied())


def may_exclude(account: Account) -> None:
    with_trail(selector({"Field": "readOnly", "Equals": ["false"]}), None)(account)


@pytest.mark.parametrize(
    "trails",
    [
        None,
        foreign_trail,
        may_exclude,
        deny_describe,
        deny_selectors,
        deny_status,
    ],
    ids=[
        "logged",
        "other account",
        "may exclude",
        "denied trails",
        "denied selectors",
        "denied status",
    ],
)
def test_logging_configuration_never_reaches_the_snapshot_or_its_gaps(
    trails: Callable[[Account], None] | None,
) -> None:
    value, gap, snapshot = logging_of(logged, trails)
    assert (gap is None) == (value is not None)
    content = snapshot.model_dump_json()
    for secret in (CANARY, ACCOUNT, "210987654321", "trail/", "LoggingRole"):
        assert secret not in content


def test_an_account_without_agents_reads_no_logging_configuration() -> None:
    account = Account()
    account.knowledge_bases()
    account.agents()
    snapshot = account.collect()
    assert not any(isinstance(node, Agent) for node in snapshot.nodes)


def test_agent_whose_arn_has_no_alias_form_is_unknown() -> None:
    account = Account()
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", agentArn="not-an-arn")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.model_logging(True)
    account.trails([])
    snapshot = account.collect()
    assert scopes(snapshot)[f"agent/{REGION}/Helper.audit_logging"] == (
        "the agent's ARN is not known, so its alias ARNs cannot be matched"
    )


def test_trail_without_an_arn_is_unknown() -> None:
    def queue(account: Account) -> None:
        account.trails([{"Name": "x", "HomeRegion": REGION, "IsMultiRegionTrail": True}])

    value, gap, _ = logging_of(logged, queue)
    assert value is None and gap == "the logging configuration does not say"


def test_trail_without_a_home_region_that_is_not_multi_region_is_unknown() -> None:
    def queue(account: Account) -> None:
        account.trails([{"Name": "x", "TrailARN": TRAIL_ARN}])

    value, gap, _ = logging_of(logged, queue)
    assert value is None and gap == "the logging configuration does not say"


def test_trail_status_without_a_logging_flag_is_unknown() -> None:
    def queue(account: Account) -> None:
        account.trails([trail()])
        account.selectors(TRAIL_ARN, COVERING)
        account.cloudtrail.add_response("get_trail_status", {}, {"Name": TRAIL_ARN})

    value, gap, _ = logging_of(logged, queue)
    assert value is None and gap == "the logging configuration does not say"


def test_an_event_data_store_turns_not_logged_into_unknown() -> None:
    value, gap, _ = logging_of(logged, no_trail, stores=("lake",))
    assert value is None
    assert gap == "a CloudTrail Lake event data store exists and its selectors were not read"


def test_denied_event_data_store_listing_is_unknown_and_the_gap_names_the_call() -> None:
    def deny(account: Account) -> None:
        account.trails([])
        account.cloudtrail.add_client_error("list_event_data_stores", **denied())

    value, gap, snapshot = logging_of(logged, deny)
    assert value is None
    assert gap == "ListEventDataStores failed: AccessDeniedException"
    assert scopes(snapshot)[f"region/{REGION}.event_data_stores"] == gap


def test_a_covering_trail_settles_the_answer_without_reading_event_data_stores() -> None:
    # The stubber fails the run if ListEventDataStores were called without a queued answer.
    assert logging_of(logged)[0] is True


def test_event_data_store_does_not_hide_a_model_logging_that_is_off() -> None:
    # Event data stores are not listed at all: the stubber fails on a call without an answer.
    value, _, _ = logging_of(no_configuration, no_trail)
    assert value is False


def uncovered_account(region: str) -> Account:
    account = helper_account(region)
    account.model_logging(True)
    account.trails([])
    return account


def empty_account(region: str) -> Account:
    account = Account(region)
    account.knowledge_bases()
    account.agents()
    return account


def agent_logging(snapshot: Snapshot, agent_id: str) -> bool | None:
    node = next(item for item in snapshot.nodes if item.id == agent_id)
    assert isinstance(node, Agent)
    return node.audit_logging


def test_an_event_data_store_of_another_scanned_region_makes_the_agent_unknown() -> None:
    first, second = uncovered_account(REGION), empty_account(OTHER)
    first.stores()
    second.stores("lake")
    snapshot = two_regions(first, second)
    assert agent_logging(snapshot, f"agent/{REGION}/Helper") is None
    assert scopes(snapshot)[f"agent/{REGION}/Helper.audit_logging"] == (
        "a CloudTrail Lake event data store exists and its selectors were not read"
    )


def test_without_an_event_data_store_in_any_scanned_region_the_agent_is_not_logged() -> None:
    first, second = uncovered_account(REGION), empty_account(OTHER)
    first.stores()
    second.stores()
    assert agent_logging(two_regions(first, second), f"agent/{REGION}/Helper") is False


def test_a_denied_listing_in_one_scanned_region_makes_the_agent_unknown() -> None:
    first, second = uncovered_account(REGION), empty_account(OTHER)
    first.stores()
    second.cloudtrail.add_client_error("list_event_data_stores", **denied())
    snapshot = two_regions(first, second)
    assert agent_logging(snapshot, f"agent/{REGION}/Helper") is None
    assert scopes(snapshot)[f"region/{OTHER}.event_data_stores"] == (
        "ListEventDataStores failed: AccessDeniedException"
    )


# IAM policies of roles (docs/specs/iam-policies.md)

POLICIES = Path(__file__).parent / "policies"
KB_ARN = f"arn:aws:bedrock:{REGION}:{ACCOUNT}:knowledge-base/ContractsIndex"
MODEL_ARN = f"arn:aws:bedrock:{REGION}::foundation-model/anthropic.claude-example-v1"
S3_READ_ONLY = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
ROLE_SCOPE = "identity/AgentRole.roles"
READ = AccessLevel.READ


def managed(name: str) -> dict[str, Any]:
    return json.loads((POLICIES / f"{name}.json").read_text())


def least_privilege() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": MODEL_ARN},
            {"Effect": "Allow", "Action": "bedrock:Retrieve", "Resource": KB_ARN},
        ],
    }


def roles_of(snapshot: Snapshot) -> dict[tuple[str, str], AccessLevel | None]:
    return {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }


DOCS = {"type": "S3", "s3Configuration": {"bucketArn": "arn:aws:s3:::contracts"}}


def agent_account(docs: dict[str, Any] = DOCS) -> Account:
    """One agent with a knowledge base, an S3 data source and a function with its own role."""
    account = Account(with_iam=True)
    account.knowledge_bases("ContractsIndex")
    account.data_sources("ContractsIndex", ("Docs", docs))
    account.agents("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    account.action_groups(
        "Helper",
        "DRAFT",
        {"actionGroupName": "act", "actionGroupExecutor": {"lambda": lambda_arn("act")}},
    )
    account.function("act", "ToolRole")
    account.agent_knowledge_bases("Helper", "DRAFT", "ContractsIndex")
    return account


def test_inline_and_managed_policies_become_access() -> None:
    """Spec 1 and 4: the six IAM calls give has_role_on with the level on each resource."""
    account = agent_account()
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("ToolRole", attached={S3_READ_ONLY: managed("s3-read-only")})
    snapshot = account.collect()
    assert roles_of(snapshot) == {
        ("identity/AgentRole", "index/eu-central-1/ContractsIndex"): READ,
        ("identity/AgentRole", "model/eu-central-1/Helper"): READ,
        ("identity/ToolRole", "store/contracts"): READ,
    }
    # The function policy is read and grants only to Bedrock, so only the bucket
    # policy that nothing reads leaves the roles undecided.
    assert scopes(snapshot)[ROLE_SCOPE] == Reason.BUCKET_POLICY.value
    assert scopes(snapshot)["identity/ToolRole.roles"] == "; ".join(
        sorted([Reason.BEYOND.value, Reason.BUCKET_POLICY.value])
    )


def lambda_policy(*actions: str, resource: str = lambda_arn("act")) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": resource}],
    }


def test_invoking_and_changing_a_function_give_access_to_the_tool_it_runs() -> None:
    """The function of the action group is named by its ARN; its tool is the target."""
    account = agent_account()
    account.role_policies("AgentRole", inline={"agent": lambda_policy("lambda:InvokeFunction")})
    account.role_policies("ToolRole", inline={"tool": lambda_policy("lambda:UpdateFunctionCode")})
    snapshot = account.collect()
    assert roles_of(snapshot) == {
        ("identity/AgentRole", "tool/eu-central-1/Helper/act"): READ,
        ("identity/ToolRole", "tool/eu-central-1/Helper/act"): AccessLevel.WRITE,
    }


def test_function_named_with_an_alias_is_the_whole_function() -> None:
    """Lambda checks a qualified ARN against policies on its own, so the alias drops away."""
    account = Account(with_iam=True)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    executor = {"lambda": f"{lambda_arn('act')}:live"}
    account.action_groups(
        "Helper", "DRAFT", {"actionGroupName": "act", "actionGroupExecutor": executor}
    )
    account.functions.add_response(
        "get_function_configuration",
        {"FunctionName": "act", "Role": role("ToolRole")},
        {"FunctionName": f"{lambda_arn('act')}:live"},
    )
    account.function_policy("act")
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.role_policies("AgentRole", inline={"agent": lambda_policy("lambda:InvokeFunction")})
    account.role_policies("ToolRole")
    snapshot = account.collect()
    assert roles_of(snapshot) == {("identity/AgentRole", "tool/eu-central-1/Helper/act"): READ}


def test_function_that_cannot_be_read_is_still_named_by_its_arn() -> None:
    account = Account(with_iam=True)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    account.action_groups(
        "Helper",
        "DRAFT",
        {"actionGroupName": "act", "actionGroupExecutor": {"lambda": lambda_arn("act")}},
    )
    account.functions.add_client_error(
        "get_function_configuration",
        service_error_code="AccessDeniedException",
        expected_params={"FunctionName": lambda_arn("act")},
    )
    account.function_policy("act", fail_at="get_policy")
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.role_policies("AgentRole", inline={"agent": lambda_policy("lambda:InvokeFunction")})
    snapshot = account.collect()
    assert roles_of(snapshot) == {("identity/AgentRole", "tool/eu-central-1/Helper/act"): READ}
    assert Reason.FUNCTION_POLICY.value in scopes(snapshot)[ROLE_SCOPE]


def test_bucket_of_a_managed_connector_gets_the_access_of_its_arn() -> None:
    """A managed S3 connector names only the bucket; policies name it by its ARN."""
    account = agent_account(
        connector({"type": "S3", "connectionConfiguration": {"bucketName": "contracts"}})
    )
    account.role_policies("AgentRole", inline={"agent": least_privilege()})
    account.role_policies("ToolRole", attached={S3_READ_ONLY: managed("s3-read-only")})
    snapshot = account.collect()
    assert roles_of(snapshot)[("identity/ToolRole", "store/contracts")] is READ


def test_managed_policy_of_two_roles_is_read_once() -> None:
    """Spec 1: the second GetPolicy is not queued, so the Stubber would refuse it."""
    account = agent_account()
    shared = {S3_READ_ONLY: managed("s3-read-only")}
    account.role_policies("AgentRole", attached=shared)
    account.role_policies("ToolRole", attached=shared, read=frozenset(shared))
    snapshot = account.collect()
    assert roles_of(snapshot)[("identity/ToolRole", "store/contracts")] is READ


@pytest.mark.parametrize(
    "operation",
    [
        "get_role",
        "list_role_policies",
        "get_role_policy",
        "list_attached_role_policies",
        "get_policy",
        "get_policy_version",
    ],
)
def test_denied_iam_call_is_a_gap_and_the_role_gets_no_access(operation: str) -> None:
    """Spec 1: AccessDenied on each call; missing data is never a pass."""
    account = agent_account()
    account.role_policies(
        "AgentRole",
        inline={"agent": least_privilege()},
        attached={S3_READ_ONLY: managed("s3-read-only")},
        fail_at=operation,
    )
    account.role_policies("ToolRole")
    snapshot = account.collect()
    name = "".join(part.capitalize() for part in operation.split("_"))
    assert scopes(snapshot)[ROLE_SCOPE] == f"{name} failed: AccessDenied"
    assert not [source for source, _ in roles_of(snapshot) if source == "identity/AgentRole"]
    assert CANARY not in snapshot.model_dump_json()


def test_role_of_another_account_is_not_read() -> None:
    """Spec 1: no IAM call is queued, so a call for the foreign role would fail the Stubber."""
    other = Account(with_iam=True)
    other.empty("Helper")
    other.aliases("Helper")
    other.details("Helper", agentResourceRoleArn="arn:aws:iam::999999999999:role/ForeignRole")
    other.action_groups("Helper", "DRAFT")
    other.agent_knowledge_bases("Helper", "DRAFT")
    foreign = other.collect()
    assert scopes(foreign)["identity/ForeignRole.roles"] == Reason.OTHER_ACCOUNT.value
    assert roles_of(foreign) == {}
    assert "999999999999" not in foreign.model_dump_json()


def test_permissions_boundary_gives_no_access_and_a_reason() -> None:
    """Spec 4: a boundary can remove access, so the policies alone state nothing certain."""
    account = agent_account()
    account.role_policies("AgentRole", inline={"agent": least_privilege()}, boundary=True)
    account.role_policies("ToolRole")
    snapshot = account.collect()
    assert scopes(snapshot)[ROLE_SCOPE] == Reason.BOUNDARY.value
    assert not [source for source, _ in roles_of(snapshot) if source == "identity/AgentRole"]


def test_document_with_an_unexpected_shape_is_a_reason() -> None:
    account = agent_account()
    account.role_policies("AgentRole", inline={"broken": {"Statement": "nothing"}})
    account.role_policies("ToolRole")
    snapshot = account.collect()
    assert Reason.UNREADABLE.value in scopes(snapshot)[ROLE_SCOPE]


def test_policy_documents_never_reach_the_snapshot() -> None:
    """Source: policies are read and dropped. Canaries sit in every text a policy can hold."""
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": CANARY,
                "Effect": "Allow",
                "Action": "bedrock:Retrieve",
                "Resource": KB_ARN,
                "Condition": {"StringEquals": {"aws:PrincipalTag/team": CANARY}},
            },
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{CANARY}/*"},
        ],
    }
    account = agent_account()
    account.role_policies("AgentRole", inline={"agent": document})
    account.role_policies("ToolRole")
    content = account.collect().model_dump_json()
    assert CANARY not in content
    assert ACCOUNT not in content


def test_a_long_list_of_inline_policies_is_read_to_the_end() -> None:
    account = Account(with_iam=True)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    account.action_groups("Helper", "DRAFT")
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.iam.add_response(
        "get_role",
        {
            "Role": {
                "Path": "/",
                "RoleName": "AgentRole",
                "RoleId": "AROAEXAMPLEEXAMPLE",
                "Arn": role("AgentRole"),
                "CreateDate": WHEN,
            }
        },
        {"RoleName": "AgentRole"},
    )
    account.iam.add_response(
        "list_role_policies",
        {"PolicyNames": ["one"], "IsTruncated": True, "Marker": "next"},
        {"RoleName": "AgentRole"},
    )
    account.iam.add_response(
        "list_role_policies",
        {"PolicyNames": ["two"], "IsTruncated": False},
        {"RoleName": "AgentRole", "Marker": "next"},
    )
    for name in ("one", "two"):
        account.iam.add_response(
            "get_role_policy",
            {
                "RoleName": "AgentRole",
                "PolicyName": name,
                "PolicyDocument": quote(json.dumps(least_privilege())),
            },
            {"RoleName": "AgentRole", "PolicyName": name},
        )
    account.iam.add_response(
        "list_attached_role_policies",
        {"AttachedPolicies": [], "IsTruncated": False},
        {"RoleName": "AgentRole"},
    )
    snapshot = account.collect()
    assert scopes(snapshot).get(ROLE_SCOPE) is None


def test_without_an_iam_client_the_roles_stay_unknown() -> None:
    snapshot = example_account().collect()
    assert scopes(snapshot)["identity/AgentRole.roles"] == bedrock.NOT_STATED
    assert roles_of(snapshot) == {}


def test_unreachable_iam_endpoint_leaves_a_gap_for_each_role_and_keeps_the_run() -> None:
    """Source: spec 1, only a failure that concerns the credentials stops the run."""

    class Unreachable:
        def get_role(self, **_: Any) -> Any:
            raise EndpointConnectionError(endpoint_url="https://iam.example.invalid")

    account = agent_account()
    account.clients = replace(account.clients, iam=Unreachable())
    snapshot = account.collect()
    gaps = scopes(snapshot)
    assert gaps[ROLE_SCOPE] == "GetRole: EndpointConnectionError"
    assert gaps["identity/ToolRole.roles"] == "GetRole: EndpointConnectionError"
    assert any(node.id == "agent/eu-central-1/Helper" for node in snapshot.nodes)
    assert "iam.example.invalid" not in snapshot.model_dump_json()


# Function policies (docs/specs/iam-policies.md, section 9). Source: the goal of reading the
# resource policies of Lambda functions, so a role that reaches the function of a tool can pass
# without a manifest.

FUNCTION_SCOPE = "tool/eu-central-1/Helper/act.function_policy"


def lets_role_call(name: str, *actions: str, qualifier: str = "") -> dict[str, Any]:
    """The Bedrock policy with a statement that lets one role call the function too."""
    resource = lambda_arn("act") + (f":{qualifier}" if qualifier else "")
    statement = {
        "Sid": "LetTheRoleCall",
        "Effect": "Allow",
        "Principal": {"AWS": role(name)},
        "Action": list(actions),
        "Resource": resource,
    }
    return {**BEDROCK_INVOKES, "Statement": [*BEDROCK_INVOKES["Statement"], statement]}


def tool_account(agent_policy: dict[str, Any] | None = None, **policies: Any) -> Account:
    """An agent whose action group the function act runs as ToolRole; ``policies`` are its own."""
    account = Account(with_iam=True)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    executor = {"lambda": lambda_arn("act")}
    account.action_groups(
        "Helper", "DRAFT", {"actionGroupName": "act", "actionGroupExecutor": executor}
    )
    account.function("act", "ToolRole", **policies)
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.role_policies("AgentRole", inline={"agent": agent_policy} if agent_policy else {})
    account.role_policies("ToolRole")
    return account


TOOL_ID = "tool/eu-central-1/Helper/act"


@pytest.mark.parametrize("policy", [BEDROCK_INVOKES, None])
def test_role_that_invokes_a_function_only_bedrock_may_call_is_decided(
    policy: dict[str, Any] | None,
) -> None:
    """A policy for the Bedrock service alone, or no policy at all, grants the role nothing."""
    account = tool_account(lambda_policy("lambda:InvokeFunction"), policy=policy)
    snapshot = account.collect()
    assert roles_of(snapshot) == {("identity/AgentRole", TOOL_ID): READ}
    assert ROLE_SCOPE not in scopes(snapshot)
    assert FUNCTION_SCOPE not in scopes(snapshot)


@pytest.mark.parametrize(
    ("actions", "level"),
    [(["lambda:InvokeFunction"], READ), (["lambda:UpdateFunctionCode"], AccessLevel.WRITE)],
)
def test_function_policy_that_names_the_role_gives_it_access(
    actions: list[str], level: AccessLevel
) -> None:
    snapshot = tool_account(policy=lets_role_call("AgentRole", *actions)).collect()
    assert roles_of(snapshot) == {("identity/AgentRole", TOOL_ID): level}
    assert ROLE_SCOPE not in scopes(snapshot)


@pytest.mark.parametrize("qualifier", ["live", "1"])
def test_policies_of_aliases_and_versions_are_read(qualifier: str) -> None:
    """Each version and alias has its own policy, and calling it is calling the tool."""
    granted = lets_role_call("AgentRole", "lambda:InvokeFunction", qualifier=qualifier)
    snapshot = tool_account(qualified={qualifier: granted}, versions=("1", "2")).collect()
    assert roles_of(snapshot) == {("identity/AgentRole", TOOL_ID): READ}
    assert ROLE_SCOPE not in scopes(snapshot)


def test_versions_on_later_pages_are_read() -> None:
    """Source: a missed page would hide a grant and let the role pass."""
    versions = tuple(str(number) for number in range(1, 8))
    granted = lets_role_call("AgentRole", "lambda:InvokeFunction", qualifier="7")
    account = tool_account(qualified={"7": granted}, versions=versions, page=3)
    assert roles_of(account.collect()) == {("identity/AgentRole", TOOL_ID): READ}


@pytest.mark.parametrize("operation", ["get_policy", "list_aliases", "list_versions_by_function"])
def test_denied_lambda_call_is_a_gap_and_keeps_the_role_open(operation: str) -> None:
    """Source: AGENTS.md, missing data gives unknown. AccessDenied on each of the three calls."""
    account = tool_account(lambda_policy("lambda:InvokeFunction"), fail_at=operation)
    snapshot = account.collect()
    name = "".join(part.capitalize() for part in operation.split("_"))
    assert scopes(snapshot)[FUNCTION_SCOPE] == f"{name} failed: AccessDeniedException"
    assert scopes(snapshot)[ROLE_SCOPE] == Reason.FUNCTION_POLICY.value
    assert CANARY not in snapshot.model_dump_json()


def test_function_with_more_versions_than_the_limit_keeps_the_role_open() -> None:
    versions = tuple(str(number) for number in range(1, MAX_QUALIFIERS + 2))
    account = tool_account(
        lambda_policy("lambda:InvokeFunction"), versions=versions, over_limit=True
    )
    snapshot = account.collect()
    assert scopes(snapshot)[FUNCTION_SCOPE] == TOO_MANY_QUALIFIERS
    assert scopes(snapshot)[ROLE_SCOPE] == Reason.FUNCTION_POLICY.value


def test_function_policy_with_an_unexpected_shape_keeps_the_role_open() -> None:
    account = tool_account(lambda_policy("lambda:InvokeFunction"), policy={"Statement": "all"})
    assert scopes(account.collect())[ROLE_SCOPE] == Reason.UNREADABLE.value


def test_function_of_another_account_is_not_read() -> None:
    """Its policy cannot be told from a missing function, so no Lambda policy call is queued."""
    foreign = "arn:aws:lambda:eu-central-1:999999999999:function:act"
    account = Account(with_iam=True)
    account.empty("Helper")
    account.aliases("Helper")
    account.details("Helper", foundationModel="anthropic.claude-example-v1")
    account.action_groups(
        "Helper", "DRAFT", {"actionGroupName": "act", "actionGroupExecutor": {"lambda": foreign}}
    )
    account.functions.add_response(
        "get_function_configuration",
        {"FunctionName": "act", "Role": "arn:aws:iam::999999999999:role/ToolRole"},
        {"FunctionName": foreign},
    )
    account.agent_knowledge_bases("Helper", "DRAFT")
    account.role_policies("AgentRole", inline={"agent": lambda_policy("lambda:*", resource="*")})
    snapshot = account.collect()
    assert scopes(snapshot)[FUNCTION_SCOPE] == ELSEWHERE
    assert Reason.FUNCTION_POLICY.value in scopes(snapshot)[ROLE_SCOPE]


def test_function_policy_values_never_reach_the_snapshot() -> None:
    """Source: AGENTS.md, never collect secrets. Canaries sit in every text a policy can hold."""
    document = {
        "Version": "2012-10-17",
        "Id": CANARY,
        "Statement": [
            {
                "Sid": CANARY,
                "Effect": "Allow",
                "Principal": {"AWS": role(CANARY)},
                "Action": "lambda:InvokeFunction",
                "Resource": lambda_arn("act"),
                "Condition": {"StringEquals": {"lambda:EventSourceToken": CANARY}},
            }
        ],
    }
    account = tool_account(lambda_policy("lambda:InvokeFunction"), policy=document)
    assert CANARY not in account.collect().model_dump_json()


# Settings of an agent's model
#
# docs/specs/deployment-settings-collectors.md, sections 1 to 3: the model invocation logging and
# the GuardDuty detector of the region set request_logging and threat_protection of the model of
# every Bedrock agent there, and network_exposure stays unknown.

HELPER_MODEL = f"model/{REGION}/Helper"
THREAT_SCOPE = f"region/{REGION}.threat_detection"


def settings_of(
    model: Callable[[Account], None] | None = None,
    guardduty: Callable[[Account], None] | None = None,
) -> tuple[ModelDeployment, dict[str, str], Snapshot]:
    """Collect one agent whose region answers as the two callables queue."""
    account = helper_account(REGION)
    if model:
        model(account)
    if guardduty:
        guardduty(account)
    snapshot = account.collect()
    found = next(node for node in snapshot.nodes if node.id == HELPER_MODEL)
    assert isinstance(found, ModelDeployment)
    return found, scopes(snapshot), snapshot


def text_not_stated(account: Account) -> None:
    account.model_logging(None)


def ai_protection_on(account: Account) -> None:
    account.detector()


def ai_protection_off(account: Account) -> None:
    account.detector(ai_protection="DISABLED")


def detector_suspended(account: Account) -> None:
    account.detector(status="DISABLED")


def no_detector(account: Account) -> None:
    account.no_detector()


def ai_protection_not_listed(account: Account) -> None:
    account.detector(ai_protection=None)


def unknown_status(account: Account) -> None:
    account.detector(status="PENDING")


def deny_model_logging(account: Account) -> None:
    account.model_queued = True
    account.bedrock.add_client_error("get_model_invocation_logging_configuration", **denied())


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        pytest.param(logged, True, id="text delivered to CloudWatch Logs"),
        pytest.param(no_configuration, False, id="no configuration"),
        pytest.param(text_delivery_off, False, id="text delivery off"),
        pytest.param(no_destination, False, id="no destination"),
    ],
)
def test_model_invocation_logging_sets_request_logging_of_the_agent_model(
    model: Callable[[Account], None], expected: bool
) -> None:
    found, gaps, _ = settings_of(model)
    assert found.request_logging is expected
    assert f"{HELPER_MODEL}.request_logging" not in gaps


@pytest.mark.parametrize(
    ("model", "reason"),
    [
        pytest.param(text_not_stated, UNCLEAR, id="text not stated"),
        pytest.param(
            deny_model_logging,
            "GetModelInvocationLoggingConfiguration failed: AccessDeniedException",
            id="denied",
        ),
    ],
)
def test_model_logging_that_is_not_known_leaves_request_logging_unknown_with_its_reason(
    model: Callable[[Account], None], reason: str
) -> None:
    found, gaps, _ = settings_of(model)
    assert found.request_logging is None
    assert gaps[f"{HELPER_MODEL}.request_logging"] == reason


@pytest.mark.parametrize(
    ("guardduty", "expected"),
    [
        pytest.param(ai_protection_on, True, id="AI Protection on"),
        pytest.param(ai_protection_off, False, id="AI Protection off"),
        pytest.param(detector_suspended, False, id="detector suspended"),
        pytest.param(no_detector, False, id="no detector"),
    ],
)
def test_guardduty_ai_protection_sets_threat_protection_of_the_agent_model(
    guardduty: Callable[[Account], None], expected: bool
) -> None:
    found, gaps, snapshot = settings_of(guardduty=guardduty)
    assert found.threat_protection is expected
    assert f"{HELPER_MODEL}.threat_protection" not in gaps
    # The detector id, its service role and its tags are dropped.
    content = snapshot.model_dump_json()
    assert DETECTOR not in content and CANARY not in content


def several_detectors(account: Account) -> None:
    account.detector_queued = True
    second = "5d1e0000000000000000000000000001"
    account.guardduty.add_response("list_detectors", {"DetectorIds": [DETECTOR, second]}, {})


def next_page(account: Account) -> None:
    account.detector_queued = True
    account.guardduty.add_response(
        "list_detectors", {"DetectorIds": [DETECTOR], "NextToken": CANARY}, {}
    )


def deny_detector(account: Account) -> None:
    account.detector_queued = True
    account.guardduty.add_response("list_detectors", {"DetectorIds": [DETECTOR]}, {})
    account.guardduty.add_client_error("get_detector", **denied())


@pytest.mark.parametrize(
    ("guardduty", "reason"),
    [
        pytest.param(ai_protection_not_listed, NO_AI_PROTECTION, id="AI Protection not listed"),
        pytest.param(unknown_status, DETECTOR_UNCLEAR, id="status of another value"),
        pytest.param(several_detectors, DETECTOR_UNCLEAR, id="two detectors"),
        pytest.param(next_page, DETECTOR_UNCLEAR, id="next page"),
        pytest.param(deny_detector, "GetDetector failed: AccessDeniedException", id="denied"),
    ],
)
def test_a_detector_that_does_not_say_leaves_threat_protection_unknown_with_its_reason(
    guardduty: Callable[[Account], None], reason: str
) -> None:
    found, gaps, snapshot = settings_of(guardduty=guardduty)
    assert found.threat_protection is None
    assert gaps[f"{HELPER_MODEL}.threat_protection"] == reason
    assert CANARY not in snapshot.model_dump_json()


def test_a_denied_detector_list_names_the_call_for_the_region() -> None:
    def deny(account: Account) -> None:
        account.detector_queued = True
        account.guardduty.add_client_error("list_detectors", **denied())

    found, gaps, _ = settings_of(guardduty=deny)
    assert found.threat_protection is None
    assert gaps[THREAT_SCOPE] == "ListDetectors failed: AccessDeniedException"
    assert gaps[f"{HELPER_MODEL}.threat_protection"] == gaps[THREAT_SCOPE]


def test_unreachable_guardduty_endpoint_leaves_threat_protection_unknown_and_keeps_the_agent() -> (
    None
):
    class Unreachable:
        def list_detectors(self, **_: Any) -> Any:
            raise EndpointConnectionError(endpoint_url=f"https://{CANARY}.example.invalid")

    account = helper_account(REGION)
    account.detector_queued = True
    account.clients = replace(account.clients, guardduty=Unreachable())
    snapshot = account.collect()
    gaps = scopes(snapshot)
    assert gaps[THREAT_SCOPE] == "ListDetectors: EndpointConnectionError"
    assert gaps[f"{HELPER_MODEL}.threat_protection"] == gaps[THREAT_SCOPE]
    assert any(node.id == f"agent/{REGION}/Helper" for node in snapshot.nodes)
    assert CANARY not in snapshot.model_dump_json()


def test_the_model_of_a_bedrock_agent_has_an_unknown_network_exposure() -> None:
    found, gaps, _ = settings_of()
    template = CloudFormationCollector(EXAMPLE / "template.yaml", WHEN).collect()
    assert found.network_exposure is None
    assert gaps[f"{HELPER_MODEL}.network_exposure"] == bedrock.NO_NETWORK_SETTING
    assert scopes(template)["model/CreditAssistant.network_exposure"] == bedrock.NO_NETWORK_SETTING


# Several accounts. Spec: docs/specs/aws-accounts.md


def accounts(by_profile: dict[str, Account], max_resources: int = 500) -> Snapshot:
    for account in by_profile.values():
        if not account.has_agentcore:
            account.no_agentcore()
        account.finish()
    stubs = [stub for account in by_profile.values() for stub in account.stubs()]
    for stub in stubs:
        stub.activate()
    try:
        return BedrockAccountsCollector(
            list(by_profile),
            [REGION],
            clients={name: {REGION: account.clients} for name, account in by_profile.items()},
            collected_at=WHEN,
            max_resources=max_resources,
        ).collect()
    finally:
        for stub in stubs:
            stub.deactivate()


def test_same_agent_id_in_two_accounts_gives_two_resources() -> None:
    snapshot = accounts({"staging": helper_account(REGION), "prod": helper_account(REGION)})
    ids = {node.id for node in snapshot.nodes}
    assert {
        f"agent/prod/{REGION}/Helper",
        f"agent/staging/{REGION}/Helper",
        f"tool/prod/{REGION}/Helper/act",
        f"tool/staging/{REGION}/Helper/act",
        f"app/prod/bedrock-{REGION}",
        f"app/staging/bedrock-{REGION}",
    } <= ids
    assert not any(node.id == f"agent/{REGION}/Helper" for node in snapshot.nodes)
    assert snapshot.source == f"bedrock:{REGION}@prod,staging"
    assert {edge.source for edge in snapshot.edges} <= ids


def test_account_that_cannot_be_read_is_a_gap_and_the_other_is_collected() -> None:
    broken = Account(REGION)
    broken.has_agentcore = True
    broken.agent.add_client_error(
        "list_knowledge_bases", service_error_code="UnrecognizedClientException"
    )
    snapshot = accounts({"prod": helper_account(REGION), "staging": broken})
    assert scopes(snapshot)["account.staging"] == "ListKnowledgeBases: UnrecognizedClientException"
    assert f"agent/prod/{REGION}/Helper" in {node.id for node in snapshot.nodes}


def test_every_account_failing_stops_the_collection() -> None:
    broken: dict[str, Account] = {}
    for name in ("prod", "staging"):
        broken[name] = Account(REGION)
        broken[name].has_agentcore = True
        broken[name].agent.add_client_error(
            "list_knowledge_bases", service_error_code="UnrecognizedClientException"
        )
    with pytest.raises(CollectionError, match="ListKnowledgeBases: UnrecognizedClientException"):
        accounts(broken)


def test_the_limit_counts_all_accounts_together() -> None:
    first, second = Account(REGION), Account(REGION)
    first.knowledge_bases("First")
    first.data_sources("First")
    first.agents()
    second.knowledge_bases("Second")
    second.agents()
    snapshot = accounts({"a": first, "b": second}, max_resources=1)
    indexes = {node.id for node in snapshot.nodes if node.id.startswith("index/")}
    assert indexes == {f"index/a/{REGION}/First"}
    assert scopes(snapshot)["region.limit"] == OVER_LIMIT


@pytest.mark.parametrize("name", ["", "a b", "prod/x", "p.q", "x" * 65])
def test_profile_name_must_be_safe_and_is_not_echoed(name: str) -> None:
    with pytest.raises(CollectionError) as error:
        BedrockAccountsCollector([name, "ok"], [REGION])
    assert name not in str(error.value) or name == ""
