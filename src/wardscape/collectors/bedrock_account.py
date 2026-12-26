"""Read Amazon Bedrock agents, knowledge bases and AgentCore resources from an AWS account.

Every call is read-only. Responses also carry instructions, API schemas and descriptions; only the
fields that the mapping needs are copied into records, and responses are never logged. boto3 is an
optional dependency and is imported only here.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import unquote, urlsplit

from wardscape.collectors.aws_logging import (
    TOOL_CALL_LOGGING,
    Coverage,
    DataEvents,
    alias_events,
    gateway_events,
    model_logging,
    runtime_events,
    selector_coverage,
)
from wardscape.collectors.base import CollectionError
from wardscape.collectors.bedrock import (
    CODE_INTERPRETER,
    MANAGED_CONNECTOR,
    USER_INPUT,
    ActionGroup,
    Arn,
    BedrockAgent,
    BedrockDataSource,
    BedrockGuardrail,
    BedrockKnowledgeBase,
    Estate,
    FunctionPolicy,
    Gateway,
    GatewayTarget,
    Harness,
    HarnessTool,
    IamRole,
    LambdaFunction,
    Ref,
    RolePolicy,
    approval_of,
    external_name,
    function_arn_text,
    hosts_of,
    managed_source_type,
    model_arn_text,
    to_snapshot,
)
from wardscape.collectors.iam import (
    FunctionStatement,
    Reason,
    Statement,
    parse_document,
    parse_function_policy,
)
from wardscape.model.nodes import Provenance
from wardscape.model.snapshot import CollectionGap, Snapshot

INSTALL_HINT = "the Bedrock collector needs boto3: install wardscape[aws]"
TEST_ALIAS = "TSTALIASID"
DRAFT = "DRAFT"
MAX_RESOURCES = 500
SEVERAL_VERSIONS = "aliases route to more than one version; only the newest was collected"
MODEL_LOGGING_OFF = "model invocation logging is not on, or does not deliver text data"
EVENT_DATA_STORE = "a CloudTrail Lake event data store exists and its selectors were not read"
NO_COVERING_TRAIL = "no logging CloudTrail trail records InvokeAgent calls of the agent"
MAY_EXCLUDE = "a CloudTrail trail has event selectors that may exclude this agent"
OTHER_TRAIL_ACCOUNT = "a CloudTrail trail belongs to another account and was not read"
NO_AGENT_ARN = "the agent's ARN is not known, so its alias ARNs cannot be matched"
NO_RUNTIME_ARN = "the runtime's ARN is not known, so its data events cannot be matched"
RUNTIME_TOOL_CALLS = (
    "a CloudTrail trail records invocations of the runtime; its tool calls are logged only by "
    "the gateways it calls, which a manifest states"
)
NO_GATEWAY_ARN = "the gateway's ARN is not known, so its data events cannot be matched"
NO_CALLER = "the gateway does not authenticate callers, so its data events may name no caller"
NO_AI_PROTECTION = "GuardDuty lists no AI Protection setting for the detector of this region"
DETECTOR_UNCLEAR = "the GuardDuty detector of this region does not say whether it is on"
# The GuardDuty feature that analyzes Bedrock and AgentCore data events and model calls.
AI_PROTECTION = "AI_PROTECTION"
# Versions and aliases of one function whose policies are read; each costs a call.
MAX_QUALIFIERS = 100
TOO_MANY_QUALIFIERS = "more versions and aliases than the limit; their policies were not read"
ELSEWHERE = "the function is in another account or region, or the account is not known"
# The code that GetPolicy answers for a function, version or alias without a policy.
NO_POLICY = "ResourceNotFoundException"


def _call_logging_scope(gateway: Gateway, target_name: str) -> str:
    return f"tool/{gateway.key}/{target_name}.call_logging"


# Inbound authorizers whose callers the data events name: JWT claims, or the SigV4 identity.
_NAMED_CALLERS = frozenset({"CUSTOM_JWT", "AWS_IAM", "AUTHENTICATE_ONLY"})
UNCLEAR = "the logging configuration does not say"
OVER_LIMIT = (
    "more agents, runtimes, gateways, targets and knowledge bases than the limit; "
    "the rest was not collected"
)

# A region name becomes part of keys and gap scopes, so only this shape is accepted.
_REGION = re.compile(r"[a-z]{2,}(-[a-z]+)+-[0-9]+")

# A harness id, a runtime id and a tool name become part of keys, ids and gap reasons, so a value
# of another shape is not kept.
_SAFE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_HARNESS_TOOL_TYPES = frozenset(
    {
        "remote_mcp",
        "agentcore_browser",
        "agentcore_gateway",
        "inline_function",
        "agentcore_code_interpreter",
    }
)

# Errors that concern the credentials or the whole account, not one resource.
_FATAL_CODES = frozenset(
    {
        "ExpiredTokenException",
        "InvalidClientTokenId",
        "InvalidSignatureException",
        "UnrecognizedClientException",
    }
)


@dataclass(frozen=True)
class Clients:
    agent: Any
    bedrock: Any
    functions: Any
    cloudtrail: Any
    agentcore: Any
    guardduty: Any
    # The IAM client. Without it the policies of roles are not read.
    iam: Any = None


class _Unreachable(CollectionError):
    """A call that failed before AWS answered, as opposed to a refused call."""


class _Budget:
    """The resources that one run may still collect, shared by all regions."""

    def __init__(self, limit: int) -> None:
        self.left = limit
        self.exceeded = False

    def spend(self) -> bool:
        if self.left > 0:
            self.left -= 1
            return True
        self.exceeded = True
        return False


class BedrockAccountCollector:
    def __init__(
        self,
        regions: Sequence[str],
        profile: str | None = None,
        clients: Mapping[str, Clients] | None = None,
        collected_at: datetime | None = None,
        max_resources: int = MAX_RESOURCES,
        budget: "_Budget | None" = None,
    ) -> None:
        # Sorted and without repeats, so that the same account always gives the same snapshot.
        self._regions = tuple(sorted(set(regions)))
        if not self._regions or not all(_REGION.fullmatch(region) for region in self._regions):
            raise CollectionError("a region name must look like eu-central-1")
        self._profile = profile
        self._clients = clients
        self._collected_at = collected_at
        self._max_resources = max_resources
        self._budget = budget

    def collect(self) -> Snapshot:
        given = self._clients or {}
        connected = {
            region: given.get(region) or _connect(region, self._profile) for region in self._regions
        }
        budget = self._budget or _Budget(self._max_resources)
        estates: list[Estate] = []
        readers: list[_AccountReader] = []
        roles: dict[str, str | None] = {}
        first_failure: CollectionError | None = None
        gaps: list[CollectionGap] = []
        for region in self._regions:
            try:
                reader = _AccountReader(connected[region], region, budget)
                estates.append(reader.read())
                readers.append(reader)
                roles.update(reader.role_arns)
            except CollectionError as error:
                # A region that is not enabled or cannot be reached must not look like an empty one.
                first_failure = first_failure or error
                gaps.append(CollectionGap(scope=f"region/{region}.collected", reason=str(error)))
        if first_failure and not estates:
            raise first_failure
        estates = _settle_event_data_stores(readers, estates)
        if budget.exceeded:
            gaps.append(CollectionGap(scope="region.limit", reason=OVER_LIMIT))
        functions = {function.key: function for item in estates for function in item.functions}
        function_policies = {
            policy.arn: policy for item in estates for policy in item.function_policies
        }
        iam = next(
            (connected[region].iam for region in self._regions if connected[region].iam), None
        )
        role_policies, role_gaps = _RoleReader(iam).read_all(roles) if iam else ((), ())
        estate = Estate(
            application=f"bedrock-{'+'.join(self._regions)}",
            agents=tuple(agent for item in estates for agent in item.agents),
            knowledge_bases=tuple(base for item in estates for base in item.knowledge_bases),
            data_sources=tuple(source for item in estates for source in item.data_sources),
            guardrails=tuple(guard for item in estates for guard in item.guardrails),
            functions=tuple(functions.values()),
            roles=tuple({role.key: role for item in estates for role in item.roles}.values()),
            gateways=tuple(gateway for item in estates for gateway in item.gateways),
            harnesses=tuple(harness for item in estates for harness in item.harnesses),
            gaps=tuple(gap for item in estates for gap in item.gaps) + tuple(gaps) + role_gaps,
            role_policies=role_policies,
            function_policies=tuple(function_policies.values()),
            provenance=Provenance.OBSERVED,
        )
        return to_snapshot(
            estate,
            source=f"bedrock:{','.join(self._regions)}",
            collected_at=self._collected_at or datetime.now(UTC),
        )


def _settle_event_data_stores(
    readers: list["_AccountReader"], estates: list[Estate]
) -> list[Estate]:
    """Turn 'not logged' into unknown when any scanned region has an event data store.

    Event data stores also record agent alias, runtime and gateway data events, and their
    selectors are not read. A store is listed only in the region that created it, so every scanned
    region is asked, and a store found in one counts for the agents, runtimes and gateways of
    all of them.
    """
    if not any(reader.pending or reader.pending_gateways for reader in readers):
        return estates
    reasons = [reader.event_data_stores() for reader in readers]
    reason = next((why for why in reasons if why), None)
    settled: list[Estate] = []
    for reader, estate in zip(readers, estates, strict=True):
        agents = estate.agents
        gateways = estate.gateways
        if reason:
            agents = tuple(
                replace(agent, audit_logging=None) if agent.key in reader.pending else agent
                for agent in agents
            )
            for key in sorted(reader.pending):
                reader.gaps.append(CollectionGap(scope=f"agent/{key}.audit_logging", reason=reason))
            gateways = tuple(
                replace(gateway, call_logging=None)
                if gateway.key in reader.pending_gateways
                else gateway
                for gateway in gateways
            )
            for gateway in gateways:
                if gateway.key in reader.pending_gateways:
                    for target in gateway.targets:
                        scope = _call_logging_scope(gateway, target.name)
                        reader.gaps.append(CollectionGap(scope=scope, reason=reason))
        settled.append(replace(estate, agents=agents, gateways=gateways, gaps=tuple(reader.gaps)))
    return settled


def _call(
    method: Callable[..., Any],
    operation: str,
    scope: str,
    gaps: list[CollectionGap],
    absent: str | None = None,
    **params: Any,
) -> Any:
    """Call AWS. ``absent`` is an error code that means the resource has nothing to return."""
    from botocore.exceptions import (  # pyright: ignore[reportMissingTypeStubs]
        BotoCoreError,
        ClientError,
    )

    try:
        return method(**params)
    except ClientError as error:
        code = str(cast(Any, error).response.get("Error", {}).get("Code", "unknown"))
        if code == absent:
            return {}
        if code in _FATAL_CODES:
            raise CollectionError(f"{operation}: {code}") from error
        gaps.append(CollectionGap(scope=scope, reason=f"{operation} failed: {code}"))
        return None
    except BotoCoreError as error:
        raise _Unreachable(f"{operation}: {type(error).__name__}") from error


def _connect(region: str, profile: str | None) -> Clients:
    try:
        import boto3  # pyright: ignore[reportMissingTypeStubs]
        from botocore.config import Config  # pyright: ignore[reportMissingTypeStubs]
        from botocore.exceptions import (  # pyright: ignore[reportMissingTypeStubs]
            BotoCoreError,
        )
    except ImportError as error:
        raise CollectionError(INSTALL_HINT) from error
    config = Config(retries={"mode": "standard"})
    try:
        session: Any = boto3.Session(profile_name=profile, region_name=region)
        return Clients(
            agent=session.client("bedrock-agent", config=config),
            bedrock=session.client("bedrock", config=config),
            functions=session.client("lambda", config=config),
            agentcore=session.client("bedrock-agentcore-control", config=config),
            cloudtrail=session.client("cloudtrail", config=config),
            guardduty=session.client("guardduty", config=config),
            iam=session.client("iam", config=config),
        )
    except BotoCoreError as error:
        # The type name says what failed. The message can repeat the profile or the region.
        raise CollectionError(f"cannot connect: {type(error).__name__}") from error


class _AccountReader:
    def __init__(self, clients: Clients, region: str, budget: "_Budget") -> None:
        self.clients = clients
        self.region = region
        self.budget = budget
        self.gaps: list[CollectionGap] = []
        self.guardrails: dict[str, BedrockGuardrail] = {}
        self.functions: dict[str, LambdaFunction] = {}
        # The policies of functions by their ARN without a version or alias.
        self.function_policies: dict[str, FunctionPolicy] = {}
        self.roles: dict[str, IamRole] = {}
        self.runtime_arns: set[str] = set()
        self.agent_arns: dict[str, Any] = {}
        self.runtime_arn_of: dict[str, Any] = {}
        self.gateway_arn_of: dict[str, Any] = {}
        # Gateways reported as not logged because no trail covers them, like `pending`.
        self.pending_gateways: set[str] = set()
        self.trails_read: list[dict[str, Any]] | str | None = None
        self.stores: str | None = None
        # Agents and runtimes reported as not logged because no trail covers them. A CloudTrail
        # Lake event data store, which may be in another scanned region, could still record them.
        self.pending: set[str] = set()
        self.selectors_read: dict[str, tuple[dict[str, Any] | None, str]] = {}
        self.statuses_read: dict[str, tuple[dict[str, Any] | None, str]] = {}
        # Role ARNs of agents, runtimes, gateways and functions, with the account of the resource
        # that uses them.
        self.role_arns: dict[str, str | None] = {}
        self.account: str | None = None

    def read(self) -> Estate:
        bases, sources = self.knowledge_bases()
        agents: list[BedrockAgent] = []
        summaries = self.pages(
            self.clients.agent.list_agents,
            "ListAgents",
            "agentSummaries",
            f"region/{self.region}.agents",
        )
        for summary in summaries or []:
            if not self.budget.spend():
                break
            if agent := self.agent(str(summary["agentId"]), {base.key for base in bases}):
                agents.append(agent)
        agents = self.threat_detection(self.logging(agents))
        runtimes: list[BedrockAgent] = []
        gateways: list[Gateway] = []
        harnesses: list[Harness] = []
        try:
            runtimes = self.runtimes()
            gateways = self.gateways()
            harnesses, backing = self.harnesses(runtimes)
            runtimes.extend(backing)
        except _Unreachable as error:
            # A region can offer Bedrock agents without the AgentCore endpoint. That must not
            # cost the agents, and must not look like a region without AgentCore.
            self.gaps.append(
                CollectionGap(scope=f"region/{self.region}.agentcore", reason=str(error))
            )
        # Outside the AgentCore block: CloudTrail that cannot be reached fails the region, as it
        # does for Bedrock agents, rather than looking like a region without AgentCore.
        agents.extend(self.runtime_logging(runtimes))
        gateways = self.gateway_logging(gateways)
        bases = [
            replace(base, arn=self.arn(f"knowledge-base/{base.key.split('/')[-1]}"))
            for base in bases
        ]
        return Estate(
            application=f"bedrock-{self.region}",
            agents=tuple(agents),
            knowledge_bases=tuple(bases),
            data_sources=tuple(sources),
            guardrails=tuple(self.guardrails.values()),
            functions=tuple(self.functions.values()),
            function_policies=tuple(self.function_policies.values()),
            roles=tuple(self.roles.values()),
            gateways=tuple(gateways),
            harnesses=tuple(harnesses),
            gaps=tuple(self.gaps),
            provenance=Provenance.OBSERVED,
        )

    def arn(self, resource: str, account: bool = True) -> Arn:
        """The ARN of a resource of this region. An unknown account stays a placeholder."""
        partition = _partition(self.region)
        if not account:
            return Arn(f"arn:{partition}:bedrock:{self.region}::{resource}")
        known = self.account is not None
        owner = self.account if known else "${AccountId}"
        return Arn(f"arn:{partition}:bedrock:{self.region}:{owner}:{resource}", not known)

    def model_arn(self, model: str) -> Arn:
        """The ARN that policies name for the model of an agent."""
        known = self.account is not None
        owner = self.account if known else "${AccountId}"
        text = model_arn_text(model, _partition(self.region), self.region, str(owner))
        # A foundation model has no account, so only a profile depends on one.
        return Arn(text, not known and text != model and ":inference-profile/" in text)

    def q(self, key: str) -> str:
        """A key with the region, because Bedrock ids are unique only within a region."""
        return f"{self.region}/{key}"

    # AgentCore

    def runtimes(self) -> list[BedrockAgent]:
        """Runtimes as agents. The code of a runtime is not read, so what it calls is a gap."""
        summaries = self.pages(
            self.clients.agentcore.list_agent_runtimes,
            "ListAgentRuntimes",
            "agentRuntimes",
            f"region/{self.region}.runtimes",
        )
        agents: list[BedrockAgent] = []
        for summary in summaries or []:
            if not self.budget.spend():
                break
            runtime_id = str(summary["agentRuntimeId"])
            key = self.q(runtime_id)
            response = self.call(
                self.clients.agentcore.get_agent_runtime,
                "GetAgentRuntime",
                f"agent/{key}",
                agentRuntimeId=runtime_id,
            )
            if response is None:
                continue
            if isinstance(response.get("agentRuntimeArn"), str):
                self.runtime_arns.add(response["agentRuntimeArn"])
            self.runtime_arn_of[key] = response.get("agentRuntimeArn")
            role = response.get("roleArn")
            role = role if isinstance(role, str) and role else None
            account = _account(response.get("agentRuntimeArn")) or _account(role)
            # A region without Bedrock agents learns its account here, so that the ARNs of its
            # knowledge bases, which policies name, are complete.
            self.account = self.account or account
            if role:
                self.role_arns.setdefault(role, account)
            agents.append(
                BedrockAgent(
                    key=key,
                    name=str(response.get("agentRuntimeName") or runtime_id),
                    role=Ref.external(role) if role else None,
                    action_groups=None,
                    knowledge_bases=None,
                    runtime=True,
                    inbound=(
                        "JWT"
                        if _field(response, "authorizerConfiguration", "customJWTAuthorizer")
                        else "IAM"
                    ),
                )
            )
        return agents

    def gateways(self) -> list[Gateway]:
        summaries = self.pages(
            self.clients.agentcore.list_gateways,
            "ListGateways",
            "items",
            f"region/{self.region}.gateways",
        )
        gateways: list[Gateway] = []
        for summary in summaries or []:
            if not self.budget.spend():
                break
            gateway_id = str(summary["gatewayId"])
            key = self.q(gateway_id)
            response = self.call(
                self.clients.agentcore.get_gateway,
                "GetGateway",
                f"gateway/{key}.targets",
                gatewayIdentifier=gateway_id,
            )
            if response is None:
                continue
            role = response.get("roleArn")
            self.gateway_arn_of[key] = response.get("gatewayArn")
            engine = _field(response, "policyEngineConfiguration")
            mode = _field(engine, "mode")
            authorizer = response.get("authorizerType")
            account = _account(response.get("gatewayArn"))
            self.account = self.account or account
            gateways.append(
                Gateway(
                    key=key,
                    authorizer=authorizer if isinstance(authorizer, str) else None,
                    policy_engine=(mode if isinstance(mode, str) else "UNKNOWN")
                    if engine
                    else None,
                    targets=self.targets(
                        gateway_id,
                        key,
                        account,
                        Ref.external(role) if isinstance(role, str) and role else None,
                    ),
                )
            )
        return gateways

    def harnesses(self, runtimes: list[BedrockAgent]) -> tuple[list[Harness], list[BedrockAgent]]:
        """Harnesses, and the agents of their runtimes that ListAgentRuntimes did not return.

        Only ids, names, tool types and names, gateway ARNs, selectors and the runtime id are
        copied; the response is dropped at once.
        """
        summaries = self.pages(
            self.clients.agentcore.list_harnesses,
            "ListHarnesses",
            "harnesses",
            f"region/{self.region}.harnesses",
        )
        gateway_keys = {arn: key for key, arn in self.gateway_arn_of.items() if arn}
        known = {runtime.key for runtime in runtimes}
        harnesses: list[Harness] = []
        added: list[BedrockAgent] = []
        for summary in summaries or []:
            if not self.budget.spend():
                break
            harness_id = summary.get("harnessId")
            if not isinstance(harness_id, str) or not _SAFE.fullmatch(harness_id):
                self.gaps.append(
                    CollectionGap(
                        scope=f"region/{self.region}.harnesses",
                        reason="a harness has an id of an unexpected shape and was not read",
                    )
                )
                continue
            key = self.q(harness_id)
            response = self.call(
                self.clients.agentcore.get_harness,
                "GetHarness",
                f"harness/{key}.tools",
                harnessId=harness_id,
            )
            if response is None:
                continue
            harness = _harness(key, _field(response, "harness"), gateway_keys, self.q)
            harnesses.append(harness)
            if harness.runtime is not None and harness.runtime not in known:
                known.add(harness.runtime)
                added.append(
                    BedrockAgent(
                        key=harness.runtime,
                        name=harness.name,
                        action_groups=None,
                        knowledge_bases=None,
                        runtime=True,
                    )
                )
        return harnesses, added

    def targets(
        self, gateway_id: str, key: str, account: str | None, role: Ref | None
    ) -> tuple[GatewayTarget, ...]:
        client = self.clients.agentcore
        listed = self.pages(
            client.list_gateway_targets,
            "ListGatewayTargets",
            "items",
            f"gateway/{key}.targets",
            gatewayIdentifier=gateway_id,
        )
        targets: list[GatewayTarget] = []
        for item in listed or []:
            if not self.budget.spend():
                break
            target_id = str(item["targetId"])
            name = str(item.get("name") or target_id)
            target_type = str(item.get("targetType") or "")
            tool_id = f"tool/{key}/{name}"
            response = self.call(
                client.get_gateway_target,
                "GetGatewayTarget",
                f"{tool_id}.origin",
                gatewayIdentifier=gateway_id,
                targetId=target_id,
            )
            if response is None:
                # Without the details neither the identity nor, with no summary type, the effect
                # is known; each gap carries the failure of the call.
                failure = self.gaps[-1].reason
                self.gaps.append(CollectionGap(scope=f"{tool_id}.identity", reason=failure))
                if not target_type:
                    self.gaps.append(CollectionGap(scope=f"{tool_id}.effect", reason=failure))
                targets.append(GatewayTarget(name, target_type))
                continue
            configuration = _field(response, "targetConfiguration")
            # The summary may leave the type out; the configuration always states it.
            target_type = target_type or _target_type(configuration)
            executor = None
            if target_type == "LAMBDA":
                arn = _field(configuration, "mcp", "lambda", "lambdaArn")
                if isinstance(arn, str) and arn:
                    executor = Ref.key(arn)
                    self.function(arn, tool_id, account)
            targets.append(
                GatewayTarget(
                    name,
                    target_type,
                    executor=executor,
                    owned=self.owned(target_type, configuration, account),
                    identities=self.credential_identities(
                        _items(response.get("credentialProviderConfigurations")), role, account
                    ),
                )
            )
        return tuple(targets)

    def owned(self, target_type: str, configuration: Any, account: str | None) -> bool | None:
        """Whether a target is a runtime of this account. The endpoint or ARN is not kept."""
        if target_type in {"MCP_SERVER", "PASSTHROUGH"}:
            endpoint = _field(configuration, "mcp", "mcpServer", "endpoint") or _field(
                configuration, "http", "passthrough", "endpoint"
            )
            return self.is_runtime_endpoint(endpoint)
        if target_type == "AGENTCORE_RUNTIME":
            runtime = _account(_field(configuration, "http", "agentcoreRuntime", "arn"))
            return account is not None and runtime == account
        return None

    def is_runtime_endpoint(self, endpoint: Any) -> bool:
        """Whether a URL is the invocation URL of a runtime that this run collected.

        The host, the path shape and the whole ARN must match: a runtime ARN in the query or on
        another host would otherwise hide a server that someone else controls.
        """
        if not isinstance(endpoint, str):
            return False
        try:
            url = urlsplit(endpoint)
        except ValueError:
            return False
        parts = url.path.split("/")
        return (
            url.hostname == f"bedrock-agentcore.{self.region}.amazonaws.com"
            and len(parts) == 4
            and parts[:2] == ["", "runtimes"]
            and parts[3] == "invocations"
            and unquote(parts[2]) in self.runtime_arns
        )

    def credential_identities(
        self, providers: list[Any], gateway_role: Ref | None, account: str | None
    ) -> tuple[Ref, ...]:
        identities: list[Ref] = []
        for provider in providers:
            kind = _field(provider, "credentialProviderType")
            if kind == "GATEWAY_IAM_ROLE" and gateway_role is not None:
                identities.append(gateway_role)
                # Read only when a target signs with it: otherwise no identity stands for the role.
                self.role_arns.setdefault(gateway_role.value, account)
            elif kind in {"OAUTH", "API_KEY"}:
                arn = _field(
                    provider,
                    "credentialProvider",
                    "oauthCredentialProvider" if kind == "OAUTH" else "apiKeyCredentialProvider",
                    "providerArn",
                )
                if isinstance(arn, str) and arn:
                    name = external_name(arn)
                    key = self.q(f"credential/{name}")
                    self.roles.setdefault(key, IamRole(key, name))
                    identities.append(Ref.key(key))
        return tuple(identities)

    # Calls

    def call(
        self,
        method: Callable[..., Any],
        operation: str,
        scope: str,
        absent: str | None = None,
        **params: Any,
    ) -> Any:
        """Call AWS. A failure for one resource becomes a gap; a failure of access stops."""
        return _call(method, operation, scope, self.gaps, absent, **params)

    def pages(
        self, method: Callable[..., Any], operation: str, key: str, scope: str, **params: Any
    ) -> list[dict[str, Any]] | None:
        items: list[dict[str, Any]] = []
        token: str | None = None
        while True:
            extra = {"nextToken": token} if token else {}
            response = self.call(method, operation, scope, **params, **extra)
            if response is None:
                return None
            items.extend(response.get(key, []))
            token = response.get("nextToken")
            if not token:
                return items

    # Knowledge bases

    def knowledge_bases(self) -> tuple[list[BedrockKnowledgeBase], list[BedrockDataSource]]:
        agent = self.clients.agent
        bases: list[BedrockKnowledgeBase] = []
        sources: list[BedrockDataSource] = []
        summaries = self.pages(
            agent.list_knowledge_bases,
            "ListKnowledgeBases",
            "knowledgeBaseSummaries",
            f"region/{self.region}.knowledge_bases",
        )
        for summary in summaries or []:
            if not self.budget.spend():
                break
            raw = str(summary["knowledgeBaseId"])
            key = self.q(raw)
            bases.append(BedrockKnowledgeBase(key, str(summary.get("name") or raw)))
            scope = f"index/{key}.content"
            listed = self.pages(
                agent.list_data_sources,
                "ListDataSources",
                "dataSourceSummaries",
                scope,
                knowledgeBaseId=raw,
            )
            for item in listed or []:
                source_id = str(item["dataSourceId"])
                response = self.call(
                    agent.get_data_source,
                    "GetDataSource",
                    scope,
                    knowledgeBaseId=raw,
                    dataSourceId=source_id,
                )
                if response is not None:
                    sources.append(
                        _data_source(
                            key,
                            self.q(source_id),
                            source_id,
                            response["dataSource"],
                            _partition(self.region),
                        )
                    )
        return bases, sources

    # Agents

    def agent(self, agent_id: str, bases: set[str]) -> BedrockAgent | None:
        agent = self.clients.agent
        scope = f"agent/{self.q(agent_id)}"
        version = self.served_version(agent_id)
        if version == DRAFT:
            response = self.call(agent.get_agent, "GetAgent", scope, agentId=agent_id)
            details = None if response is None else response["agent"]
        else:
            response = self.call(
                agent.get_agent_version,
                "GetAgentVersion",
                scope,
                agentId=agent_id,
                agentVersion=version,
            )
            details = None if response is None else response["agentVersion"]
        if details is None:
            return None

        self.agent_arns[self.q(agent_id)] = details.get("agentArn")
        role = details.get("agentResourceRoleArn")
        model = details.get("foundationModel")
        collaboration = details.get("agentCollaboration")
        account = _account(details.get("agentArn")) or _account(role)
        self.account = self.account or account
        if role:
            self.role_arns.setdefault(str(role), account)
        return BedrockAgent(
            key=self.q(agent_id),
            name=str(details.get("agentName") or agent_id),
            model=Ref.external(model) if model else None,
            model_arn=self.model_arn(str(model)) if model else None,
            role=Ref.external(role) if role else None,
            guardrail=self.guardrail(details.get("guardrailConfiguration"), scope),
            action_groups=self.action_groups(agent_id, version, account),
            knowledge_bases=self.agent_knowledge_bases(agent_id, version, bases),
            has_collaborators=collaboration not in {None, "DISABLED"},
            memory_types=tuple(
                str(kind)
                for kind in _items(_field(details, "memoryConfiguration", "enabledMemoryTypes"))
            ),
        )

    # Logging

    def logging(self, agents: list[BedrockAgent]) -> list[BedrockAgent]:
        """Set audit_logging of each agent from model invocation logging and CloudTrail.

        Model invocation logging also records each request to the agent's model, so it sets the
        model's request_logging.
        """
        if not agents:
            return agents
        model, model_reason = self.model_invocation_logging()
        result: list[BedrockAgent] = []
        for agent in agents:
            arn = self.agent_arns.get(agent.key)
            coverage, reason = self.trail_coverage(arn, alias_events(arn), NO_AGENT_ARN)
            if model is False or coverage is Coverage.NONE:
                logged: bool | None = False
                if model is not False:
                    self.pending.add(agent.key)
            elif model is True and coverage is Coverage.COVERED:
                logged = True
            else:
                logged = None
                why = model_reason if model is None else reason
                self.gaps.append(
                    CollectionGap(scope=f"agent/{agent.key}.audit_logging", reason=why)
                )
            if model is None:
                self.gaps.append(
                    CollectionGap(scope=f"model/{agent.key}.request_logging", reason=model_reason)
                )
            result.append(replace(agent, audit_logging=logged, model_request_logging=model))
        return result

    def threat_detection(self, agents: list[BedrockAgent]) -> list[BedrockAgent]:
        """Set whether GuardDuty AI Protection watches the requests to each agent's model."""
        if not agents:
            return agents
        protected, reason = self.ai_protection()
        if protected is None:
            for agent in agents:
                scope = f"model/{agent.key}.threat_protection"
                self.gaps.append(CollectionGap(scope=scope, reason=reason))
        return [replace(agent, model_threat_protection=protected) for agent in agents]

    def ai_protection(self) -> tuple[bool | None, str]:
        """Whether the region's GuardDuty detector runs AI Protection, or why it is not known.

        Only status values are read; the detector id goes back to GetDetector and nowhere else.
        """
        scope = f"region/{self.region}.threat_detection"
        guardduty = self.clients.guardduty
        try:
            listed = self.call(guardduty.list_detectors, "ListDetectors", scope)
            if listed is None:
                return None, self.gaps[-1].reason
            found = listed.get("DetectorIds")
            ids = _items(found)
            # A region has at most one detector, so a second id or page is not understood.
            if not isinstance(found, list) or listed.get("NextToken") or len(ids) > 1:
                return None, DETECTOR_UNCLEAR
            if not ids:
                return False, ""
            if not isinstance(ids[0], str):
                return None, DETECTOR_UNCLEAR
            detector = self.call(guardduty.get_detector, "GetDetector", scope, DetectorId=ids[0])
        except _Unreachable as error:
            # A region whose GuardDuty endpoint cannot be reached keeps its agents.
            self.gaps.append(CollectionGap(scope=scope, reason=str(error)))
            return None, str(error)
        if detector is None:
            return None, self.gaps[-1].reason
        return _ai_protection(detector)

    def runtime_logging(self, runtimes: list[BedrockAgent]) -> list[BedrockAgent]:
        """Set audit_logging of each runtime from the trails that record its invocations.

        Invocation events hold no tool calls, so a covered runtime stays unknown, and model
        invocation logging does not count because a runtime states no model.
        """
        result: list[BedrockAgent] = []
        for runtime in runtimes:
            arn = self.runtime_arn_of.get(runtime.key)
            coverage, reason = self.trail_coverage(arn, runtime_events(arn), NO_RUNTIME_ARN)
            logged: bool | None = None
            if coverage is Coverage.NONE:
                logged = False
                self.pending.add(runtime.key)
            elif coverage is Coverage.COVERED:
                # Only the tool calls are missing; a manifest link to gateways can supply them.
                scope = f"agent/{runtime.key}.{TOOL_CALL_LOGGING}"
                self.gaps.append(CollectionGap(scope=scope, reason=RUNTIME_TOOL_CALLS))
            else:
                self.gaps.append(
                    CollectionGap(scope=f"agent/{runtime.key}.audit_logging", reason=reason)
                )
            result.append(replace(runtime, audit_logging=logged))
        return result

    def gateway_logging(self, gateways: list[Gateway]) -> list[Gateway]:
        """Set call_logging of each gateway from the trails that record its InvokeGateway events."""
        result: list[Gateway] = []
        for gateway in gateways:
            if not gateway.targets:
                result.append(gateway)
                continue
            arn = self.gateway_arn_of.get(gateway.key)
            coverage, reason = self.trail_coverage(arn, gateway_events(arn), NO_GATEWAY_ARN)
            logged: bool | None = None
            if coverage is Coverage.NONE:
                logged = False
                self.pending_gateways.add(gateway.key)
            elif coverage is Coverage.COVERED and gateway.authorizer in _NAMED_CALLERS:
                logged = True
            else:
                why = NO_CALLER if coverage is Coverage.COVERED else reason
                for target in gateway.targets:
                    scope = _call_logging_scope(gateway, target.name)
                    self.gaps.append(CollectionGap(scope=scope, reason=why))
            result.append(replace(gateway, call_logging=logged))
        return result

    def model_invocation_logging(self) -> tuple[bool | None, str]:
        scope = f"region/{self.region}.model_logging"
        response = self.call(
            self.clients.bedrock.get_model_invocation_logging_configuration,
            "GetModelInvocationLoggingConfiguration",
            scope,
        )
        if response is None:
            return None, self.gaps[-1].reason
        enabled = model_logging(response)
        return enabled, MODEL_LOGGING_OFF if enabled is False else UNCLEAR

    def trails(self) -> list[dict[str, Any]] | str:
        """The trails visible from this region, or the reason they could not be read."""
        if self.trails_read is None:
            response = self.call(
                self.clients.cloudtrail.describe_trails,
                "DescribeTrails",
                f"region/{self.region}.trails",
                includeShadowTrails=True,
            )
            self.trails_read = (
                self.gaps[-1].reason
                if response is None
                else [item for item in _items(response.get("trailList")) if isinstance(item, dict)]
            )
        return self.trails_read

    def trail_coverage(
        self, arn: Any, events: DataEvents | None, no_arn: str
    ) -> tuple[Coverage, str]:
        """Whether a logging trail of the account of ``arn`` records the invocations of ``events``.

        ``no_arn`` is the reason when the ARN has no usable shape.
        """
        trails = self.trails()
        if isinstance(trails, str):
            return Coverage.UNKNOWN, trails
        account = _account(arn)
        if account is None or events is None:
            return Coverage.UNKNOWN, no_arn
        doubt: str | None = None
        for trail in trails:
            trail_arn = trail.get("TrailARN")
            home = trail.get("HomeRegion")
            if not isinstance(trail_arn, str):
                doubt = doubt or UNCLEAR
                continue
            if not trail.get("IsMultiRegionTrail") and home != self.region:
                if not isinstance(home, str):
                    doubt = doubt or UNCLEAR
                continue
            if _account(trail_arn) != account:
                doubt = doubt or OTHER_TRAIL_ACCOUNT
                continue
            selectors, reason = self.trail_selectors(trail_arn)
            if selectors is None:
                doubt = doubt or reason
                continue
            coverage = selector_coverage(selectors, events)
            if coverage is Coverage.NONE:
                continue
            if coverage is Coverage.UNKNOWN:
                doubt = doubt or MAY_EXCLUDE
                continue
            status, reason = self.trail_status(trail_arn)
            if status is None or not isinstance(status.get("IsLogging"), bool):
                doubt = doubt or reason or UNCLEAR
            elif status["IsLogging"]:
                return Coverage.COVERED, ""
        if doubt:
            return Coverage.UNKNOWN, doubt
        return Coverage.NONE, NO_COVERING_TRAIL

    def event_data_stores(self) -> str | None:
        """The reason why the trails do not settle the answer, or None if no store exists."""
        if self.stores is None:
            response = self.call(
                self.clients.cloudtrail.list_event_data_stores,
                "ListEventDataStores",
                f"region/{self.region}.event_data_stores",
            )
            if response is None:
                self.stores = self.gaps[-1].reason
            elif response.get("EventDataStores") or response.get("NextToken"):
                self.stores = EVENT_DATA_STORE
            else:
                self.stores = ""
        return self.stores or None

    def trail_selectors(self, trail_arn: str) -> tuple[dict[str, Any] | None, str]:
        if trail_arn not in self.selectors_read:
            response = self.call(
                self.clients.cloudtrail.get_event_selectors,
                "GetEventSelectors",
                f"region/{self.region}.trail_selectors",
                TrailName=trail_arn,
            )
            self.selectors_read[trail_arn] = (
                (response, "") if response is not None else (None, self.gaps[-1].reason)
            )
        return self.selectors_read[trail_arn]

    def trail_status(self, trail_arn: str) -> tuple[dict[str, Any] | None, str]:
        if trail_arn not in self.statuses_read:
            response = self.call(
                self.clients.cloudtrail.get_trail_status,
                "GetTrailStatus",
                f"region/{self.region}.trail_status",
                Name=trail_arn,
            )
            self.statuses_read[trail_arn] = (
                (response, "") if response is not None else (None, self.gaps[-1].reason)
            )
        return self.statuses_read[trail_arn]

    def served_version(self, agent_id: str) -> str:
        """The newest version that an alias other than the test alias routes to, or DRAFT."""
        aliases = self.pages(
            self.clients.agent.list_agent_aliases,
            "ListAgentAliases",
            "agentAliasSummaries",
            f"agent/{self.q(agent_id)}.versions",
            agentId=agent_id,
        )
        versions = {
            str(route["agentVersion"])
            for alias in aliases or []
            if alias.get("agentAliasId") != TEST_ALIAS
            for route in alias.get("routingConfiguration", [])
            if str(route.get("agentVersion", "")).isdigit()
        }
        if len(versions) > 1:
            self.gaps.append(
                CollectionGap(scope=f"agent/{self.q(agent_id)}.versions", reason=SEVERAL_VERSIONS)
            )
        return max(versions, key=int) if versions else DRAFT

    def guardrail(self, configuration: Any, scope: str) -> Ref | None:
        if not configuration or not configuration.get("guardrailIdentifier"):
            return None
        identifier = str(configuration["guardrailIdentifier"])
        version = str(configuration.get("guardrailVersion") or DRAFT)
        key = self.q(f"{identifier}@{version}")
        if key not in self.guardrails:
            params = {"guardrailIdentifier": identifier}
            if version != DRAFT:
                params["guardrailVersion"] = version
            response = self.call(
                self.clients.bedrock.get_guardrail, "GetGuardrail", f"{scope}.guardrail", **params
            )
            prompt_filter = None if response is None else _prompt_attack_filter(response)
            self.guardrails[key] = BedrockGuardrail(key, prompt_filter)
        return Ref.key(key)

    def action_groups(
        self, agent_id: str, version: str, account: str | None
    ) -> tuple[ActionGroup, ...]:
        agent = self.clients.agent
        summaries = self.pages(
            agent.list_agent_action_groups,
            "ListAgentActionGroups",
            "actionGroupSummaries",
            f"agent/{self.q(agent_id)}.tools",
            agentId=agent_id,
            agentVersion=version,
        )
        groups: list[ActionGroup] = []
        for summary in summaries or []:
            if summary.get("actionGroupState") == "DISABLED":
                continue
            name = str(summary.get("actionGroupName") or summary["actionGroupId"])
            response = self.call(
                agent.get_agent_action_group,
                "GetAgentActionGroup",
                f"tool/{self.q(agent_id)}/{name}.effect",
                agentId=agent_id,
                agentVersion=version,
                actionGroupId=summary["actionGroupId"],
            )
            if response is not None:
                group = self.action_group(agent_id, name, response["agentActionGroup"], account)
                if group is not None:
                    groups.append(group)
        return tuple(groups)

    def action_group(
        self, agent_id: str, name: str, details: Any, account: str | None
    ) -> ActionGroup | None:
        signature = details.get("parentActionSignature")
        if signature == USER_INPUT:
            return None
        if signature == CODE_INTERPRETER:
            return ActionGroup(name, signature=signature)
        returns_control = (
            _field(details, "actionGroupExecutor", "customControl") == "RETURN_CONTROL"
        )
        function = None
        if arn := _field(details, "actionGroupExecutor", "lambda"):
            function = Ref.key(str(arn))
            self.function(str(arn), f"tool/{self.q(agent_id)}/{name}", account)
        approval = None
        if _field(details, "functionSchema") is not None and not returns_control:
            functions = _items(_field(details, "functionSchema", "functions"))
            approval = approval_of([_field(item, "requireConfirmation") for item in functions])
        return ActionGroup(
            name,
            signature=signature,
            approval=approval,
            executor=function,
            returns_control=returns_control,
        )

    def function(self, arn: str, tool_id: str, account: str | None) -> None:
        if arn in self.functions:
            return
        response = self.call(
            self.clients.functions.get_function_configuration,
            "GetFunctionConfiguration",
            f"{tool_id}.identity",
            FunctionName=arn,
        )
        if response is None:
            # Neither the role nor the owner of a function that cannot be read is known.
            failure = self.gaps[-1]
            self.gaps.append(CollectionGap(scope=f"{tool_id}.origin", reason=failure.reason))
            self.function_policy(arn, tool_id, account)
            return
        self.function_policy(arn, tool_id, account)
        role = response.get("Role")
        if role:
            self.role_arns.setdefault(str(role), account)
        text = function_arn_text(arn)
        self.functions[arn] = LambdaFunction(
            arn,
            Ref.external(role) if role else None,
            same_owner=account is not None and _account(arn) == account,
            arn=Arn(text) if text else None,
        )

    def function_policy(self, arn: str, tool_id: str, account: str | None) -> None:
        """Read the policies of a function, its versions and its aliases, once per function.

        Only the access of roles needs them, so they are not read when role policies are not. A
        function of another account or region is not read: the regional client cannot tell its
        missing policy from a missing function.
        """
        function = function_arn_text(arn)
        if self.clients.iam is None or function is None or function in self.function_policies:
            return
        scope = f"{tool_id}.function_policy"
        parts = function.split(":")
        if account is None or parts[3] != self.region or parts[4] != account:
            self.gaps.append(CollectionGap(scope=scope, reason=ELSEWHERE))
            policy = FunctionPolicy(function, reasons=(Reason.FUNCTION_POLICY,))
            self.function_policies[function] = policy
            return
        results = [self.policy(function, None, scope)]
        failed = results[0] is Reason.FUNCTION_POLICY
        qualifiers = None if failed else self.qualifiers(function, scope)
        for qualifier in qualifiers or ():
            results.append(self.policy(function, qualifier, scope))
            # A refused call is refused for the other versions too; one gap says it.
            if results[-1] is Reason.FUNCTION_POLICY:
                break
        statements = [item for found in results if isinstance(found, tuple) for item in found]
        reasons = {found for found in results if isinstance(found, Reason)}
        if qualifiers is None:
            reasons.add(Reason.FUNCTION_POLICY)
        self.function_policies[function] = FunctionPolicy(
            function, tuple(statements), tuple(sorted(reasons))
        )

    def policy(
        self, function: str, qualifier: str | None, scope: str
    ) -> tuple[FunctionStatement, ...] | Reason:
        """The statements of the policy of a function, version or alias, or why there are none."""
        extra = {"Qualifier": qualifier} if qualifier else {}
        response = self.call(
            self.clients.functions.get_policy,
            "GetPolicy",
            scope,
            absent=NO_POLICY,
            FunctionName=function,
            **extra,
        )
        if response is None:
            return Reason.FUNCTION_POLICY
        if "Policy" not in response:
            return ()
        resource = f"{function}:{qualifier}" if qualifier else function
        parsed = parse_function_policy(response["Policy"], resource)
        return Reason.UNREADABLE if parsed is None else parsed

    def qualifiers(self, function: str, scope: str) -> list[str] | None:
        """The aliases and published versions of a function, each of which has its own policy.

        None when they could not be listed or are more than the limit.
        """
        names: list[str] = []
        listings = (
            (self.clients.functions.list_aliases, "ListAliases", "Aliases", "Name"),
            (
                self.clients.functions.list_versions_by_function,
                "ListVersionsByFunction",
                "Versions",
                "Version",
            ),
        )
        for method, operation, key, field in listings:
            marker: str | None = None
            while True:
                extra = {"Marker": marker} if marker else {}
                response = self.call(method, operation, scope, FunctionName=function, **extra)
                if response is None:
                    return None
                for item in response.get(key, []):
                    name = item.get(field)
                    # $LATEST is the function itself; Lambda adds no policy to it.
                    if isinstance(name, str) and name and name != "$LATEST":
                        names.append(name)
                if len(names) > MAX_QUALIFIERS:
                    self.gaps.append(CollectionGap(scope=scope, reason=TOO_MANY_QUALIFIERS))
                    return None
                marker = response.get("NextMarker")
                if not marker:
                    break
        return names

    def agent_knowledge_bases(
        self, agent_id: str, version: str, bases: set[str]
    ) -> tuple[Ref, ...]:
        summaries = self.pages(
            self.clients.agent.list_agent_knowledge_bases,
            "ListAgentKnowledgeBases",
            "agentKnowledgeBaseSummaries",
            f"agent/{self.q(agent_id)}.knowledge",
            agentId=agent_id,
            agentVersion=version,
        )
        return tuple(
            Ref.key(key) if key in bases else Ref.external(key)
            for summary in summaries or []
            if summary.get("knowledgeBaseState") != "DISABLED"
            for key in [self.q(str(summary["knowledgeBaseId"]))]
        )


_CONFIGURED_TARGETS = {
    ("mcp", "openApiSchema"): "OPEN_API_SCHEMA",
    ("mcp", "smithyModel"): "SMITHY_MODEL",
    ("mcp", "lambda"): "LAMBDA",
    ("mcp", "mcpServer"): "MCP_SERVER",
    ("mcp", "apiGateway"): "API_GATEWAY",
    ("mcp", "connector"): "CONNECTOR",
    ("http", "agentcoreRuntime"): "AGENTCORE_RUNTIME",
    ("http", "passthrough"): "PASSTHROUGH",
    ("http", "connector"): "HTTP_CONNECTOR",
    ("inference", "provider"): "PROVIDER",
    ("inference", "connector"): "PROVIDER",
}


def _harness(
    key: str, data: Any, gateway_keys: Mapping[str, str], qualify: Callable[[str], str]
) -> Harness:
    """The allowed fields of a harness; a value of an unexpected shape is left out."""
    unread: list[str] = []

    def text(value: object, fallback: str = "") -> str:
        return value if isinstance(value, str) and _SAFE.fullmatch(value) else fallback

    tools: list[HarnessTool] = []
    for item in _items(_field(data, "tools")):
        name = text(_field(item, "name"))
        kind = _field(item, "type")
        if not name:
            unread.append("a tool has a name of an unexpected shape")
            continue
        if kind not in _HARNESS_TOOL_TYPES:
            unread.append(f"the tool {name} has a type that is not known")
            continue
        gateway = None
        if kind == "agentcore_gateway":
            arn = _field(item, "config", "agentCoreGateway", "gatewayArn")
            gateway = gateway_keys.get(arn) if isinstance(arn, str) else None
        tools.append(HarnessTool(str(kind), name, gateway))
    selectors = _field(data, "allowedTools")
    runtime_id = text(_field(data, "environment", "agentCoreRuntimeEnvironment", "agentRuntimeId"))
    arn = _field(data, "arn")
    version = _field(data, "harnessVersion")
    return Harness(
        key=key,
        name=text(_field(data, "harnessName"), key.split("/")[-1]),
        arn=arn if isinstance(arn, str) else "",
        version=version if isinstance(version, str) else "",
        runtime=qualify(runtime_id) if runtime_id else None,
        tools=tuple(tools),
        allowed_tools=tuple(item for item in _items(selectors) if isinstance(item, str)),
        unread=tuple(unread),
    )


def _target_type(configuration: Any) -> str:
    for (protocol, name), target_type in _CONFIGURED_TARGETS.items():
        if _field(configuration, protocol, name) is not None:
            return target_type
    return ""


def _data_source(
    base: str, key: str, source_id: str, details: Any, partition: str
) -> BedrockDataSource:
    configuration = _field(details, "dataSourceConfiguration")
    source_type = _field(configuration, "type")
    if source_type == MANAGED_CONNECTOR:
        parameters = _field(
            configuration, "managedKnowledgeBaseConnectorConfiguration", "connectorParameters"
        )
        connection = _field(parameters, "connectionConfiguration")
        source_type = managed_source_type(_field(parameters, "type"))
        urls = [*_items(_field(connection, "seedUrls")), *_items(_field(connection, "siteMapUrls"))]
        # A managed connector gives only the bucket name; policies name the bucket by this ARN.
        name = _field(connection, "bucketName")
        bucket = f"arn:{partition}:s3:::{name}" if isinstance(name, str) and name else None
    else:
        seeds = _items(
            _field(
                configuration,
                "webConfiguration",
                "sourceConfiguration",
                "urlConfiguration",
                "seedUrls",
            )
        )
        urls = [_field(seed, "url") for seed in seeds]
        bucket = _field(configuration, "s3Configuration", "bucketArn")
    return BedrockDataSource(
        key=key,
        name=str(_field(details, "name") or source_id),
        knowledge_base=Ref.key(base),
        source_type=source_type if isinstance(source_type, str) else None,
        hosts=hosts_of(urls),
        bucket=Ref.external(bucket) if isinstance(bucket, str) and bucket else None,
    )


def _ai_protection(detector: Any) -> tuple[bool | None, str]:
    """AI Protection from a GetDetector response: on, off, or None with the reason."""
    status = _field(detector, "Status")
    if status == "DISABLED":
        return False, ""
    features = _field(detector, "Features")
    if status != "ENABLED" or not isinstance(features, list):
        return None, DETECTOR_UNCLEAR
    states = {
        _field(feature, "Status")
        for feature in cast(list[Any], features)
        if _field(feature, "Name") == AI_PROTECTION
    }
    if not states:
        # GuardDuty leaves out the features that a region does not offer.
        return None, NO_AI_PROTECTION
    if states == {"ENABLED"}:
        return True, ""
    if states == {"DISABLED"}:
        return False, ""
    return None, DETECTOR_UNCLEAR


def _prompt_attack_filter(guardrail: Any) -> bool:
    return any(
        _field(item, "type") == "PROMPT_ATTACK"
        and _field(item, "inputStrength") in {"LOW", "MEDIUM", "HIGH"}
        and _field(item, "inputEnabled") is not False
        and _field(item, "inputAction") != "NONE"
        for item in _items(_field(guardrail, "contentPolicy", "filters"))
    )


def _field(value: Any, *path: str) -> Any:
    """A nested field of a response, or None if any part is missing."""
    for name in path:
        if not isinstance(value, dict):
            return None
        value = cast(dict[str, Any], value).get(name)
    return value


def _items(value: Any) -> list[Any]:
    return cast(list[Any], value) if isinstance(value, list) else []


def _account(arn: object) -> str | None:
    """The account id in an ARN, or None if the value is not an ARN with one."""
    if not isinstance(arn, str):
        return None
    parts = arn.split(":", 5)
    return parts[4] if len(parts) == 6 and parts[0] == "arn" and parts[4] else None


def _partition(region: str) -> str:
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws-cn" if region.startswith("cn-") else "aws"


class _RoleReader:
    """Read the policies of roles. Documents are parsed into statements and dropped at once."""

    def __init__(self, iam: Any) -> None:
        self.iam = iam
        self.gaps: list[CollectionGap] = []
        # A managed policy is read once: its statements (None if the document has an unexpected
        # shape), or the reason that it could not be read. The document itself is dropped.
        self.managed: dict[str, tuple[tuple[Statement, ...] | None, str | None]] = {}

    def read_all(
        self, roles: Mapping[str, str | None]
    ) -> tuple[tuple[RolePolicy, ...], tuple[CollectionGap, ...]]:
        policies: list[RolePolicy] = []
        for arn in sorted(roles):
            try:
                policy = self.read(arn, roles[arn])
            except _Unreachable as error:
                # Only a failure that concerns the credentials stops a run, as for the other calls.
                scope = f"identity/{external_name(arn)}.roles"
                self.gaps.append(CollectionGap(scope=scope, reason=str(error)))
                continue
            if policy is not None:
                policies.append(policy)
        return tuple(policies), tuple(self.gaps)

    def read(self, arn: str, agent_account: str | None) -> RolePolicy | None:
        scope = f"identity/{external_name(arn)}.roles"
        owner = _account(arn)
        if owner is not None and agent_account is not None and owner != agent_account:
            self.gaps.append(CollectionGap(scope=scope, reason=Reason.OTHER_ACCOUNT.value))
            return None
        name = external_name(arn)
        failures: list[CollectionGap] = []
        role = _call(self.iam.get_role, "GetRole", scope, failures, RoleName=name)
        documents: list[tuple[Statement, ...] | None] = []
        if role is not None:
            documents = self.documents(name, scope, failures)
        if failures or role is None:
            self.gaps.append(failures[0])
            return None
        reasons: set[Reason] = set()
        if _field(role, "Role", "PermissionsBoundary") is not None:
            reasons.add(Reason.BOUNDARY)
        statements: list[Statement] = []
        for parsed in documents:
            if parsed is None:
                reasons.add(Reason.UNREADABLE)
            else:
                statements.extend(parsed)
        return RolePolicy(
            Ref.external(arn), tuple(statements), tuple(sorted(reasons)), arn=Arn(arn)
        )

    def documents(
        self, name: str, scope: str, failures: list[CollectionGap]
    ) -> list[tuple[Statement, ...] | None]:
        """The statements of each policy of a role. Each document is parsed and dropped at once."""
        documents: list[tuple[Statement, ...] | None] = []
        names = self.pages(
            self.iam.list_role_policies, "ListRolePolicies", "PolicyNames", scope, failures, name
        )
        if names is None:
            return documents
        for policy_name in names:
            response = _call(
                self.iam.get_role_policy,
                "GetRolePolicy",
                scope,
                failures,
                RoleName=name,
                PolicyName=policy_name,
            )
            if response is None:
                return documents
            documents.append(parse_document(response.get("PolicyDocument")))
        attached = self.pages(
            self.iam.list_attached_role_policies,
            "ListAttachedRolePolicies",
            "AttachedPolicies",
            scope,
            failures,
            name,
        )
        for item in attached or []:
            document = self.managed_document(str(item.get("PolicyArn", "")), scope, failures)
            if failures:
                break
            documents.append(document)
        return documents

    def managed_document(
        self, arn: str, scope: str, failures: list[CollectionGap]
    ) -> tuple[Statement, ...] | None:
        """The statements of the default version of a managed policy, read once for all roles."""
        if arn not in self.managed:
            local: list[CollectionGap] = []
            policy = _call(self.iam.get_policy, "GetPolicy", scope, local, PolicyArn=arn)
            version = _field(policy, "Policy", "DefaultVersionId")
            response = None
            if policy is not None and isinstance(version, str):
                response = _call(
                    self.iam.get_policy_version,
                    "GetPolicyVersion",
                    scope,
                    local,
                    PolicyArn=arn,
                    VersionId=version,
                )
            document = parse_document(_field(response, "PolicyVersion", "Document"))
            self.managed[arn] = (document, local[0].reason if local else None)
        document, failure = self.managed[arn]
        if failure is not None:
            failures.append(CollectionGap(scope=scope, reason=failure))
            return None
        return document

    def pages(
        self,
        method: Callable[..., Any],
        operation: str,
        key: str,
        scope: str,
        failures: list[CollectionGap],
        name: str,
    ) -> list[Any] | None:
        items: list[Any] = []
        marker: str | None = None
        while True:
            extra = {"Marker": marker} if marker else {}
            response = _call(method, operation, scope, failures, RoleName=name, **extra)
            if response is None:
                return None
            items.extend(response.get(key, []))
            marker = response.get("Marker") if response.get("IsTruncated") else None
            if not marker:
                return items
