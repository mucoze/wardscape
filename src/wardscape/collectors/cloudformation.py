"""Read Amazon Bedrock resources from a CloudFormation template.

Only the properties that the mapping needs are read. Instructions, prompts, descriptions,
parameter values, function code and environment variables are never touched, because they can hold
business content or secrets.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import yaml

from wardscape.collectors import cloudformation_policies as policies
from wardscape.collectors import safe_json, safe_yaml
from wardscape.collectors.base import CollectionError
from wardscape.collectors.bedrock import (
    CODE_INTERPRETER,
    MANAGED_CONNECTOR,
    UNRESOLVED,
    USER_INPUT,
    ActionGroup,
    Arn,
    BedrockAgent,
    BedrockDataSource,
    BedrockGuardrail,
    BedrockKnowledgeBase,
    Estate,
    IamRole,
    LambdaFunction,
    Ref,
    approval_of,
    hosts_of,
    managed_source_type,
    to_snapshot,
)
from wardscape.model.nodes import Approval
from wardscape.model.snapshot import CollectionGap, Snapshot

MAX_BYTES = 5 * 1024 * 1024
TRANSFORM = "a transform can change the deployed resources"
AGENTCORE_NOT_READ = (
    "AgentCore resources in a template are not read; wardscape collect bedrock reads them "
    "from the account"
)

NO_INVOCATION_LOGGING = (
    "model invocation logging has no CloudFormation resource type; wardscape collect bedrock "
    "reads it from the account"
)
NO_DETECTOR = (
    "the template declares no GuardDuty detector; the detector of the account and region "
    "decides, and wardscape collect bedrock reads it"
)
SEVERAL_DETECTORS = "the template declares more than one GuardDuty detector"
NO_AI_PROTECTION = "the GuardDuty detector of the template does not state AI Protection"
DETECTOR_ODD = "the GuardDuty detector of the template has a value that is not understood"
DETECTOR = "AWS::GuardDuty::Detector"

# The template properties of these types differ from the API that the account collector maps, so
# they are not read. Each one is a gap under the scope prefix that the account collector uses.
_AGENTCORE_PREFIXES = {
    "AWS::BedrockAgentCore::Runtime": "agent",
    "AWS::BedrockAgentCore::Gateway": "gateway",
    "AWS::BedrockAgentCore::GatewayTarget": "tool",
}

# Intrinsic functions in their short YAML form, such as !GetAtt, and their long form.
_FUNCTIONS = (
    "And",
    "Base64",
    "Cidr",
    "Equals",
    "FindInMap",
    "GetAZs",
    "GetAtt",
    "If",
    "ImportValue",
    "Join",
    "Length",
    "Not",
    "Or",
    "Select",
    "Split",
    "Sub",
    "ToJsonString",
    "Transform",
)


class _TemplateLoader(safe_yaml.StrictLoader):
    """The strict loader, extended with the short forms of intrinsic functions."""


def _intrinsic(name: str) -> Callable[[_TemplateLoader, yaml.Node], dict[str, Any]]:
    key = name if name in {"Ref", "Condition"} else f"Fn::{name}"

    def construct(loader: _TemplateLoader, node: yaml.Node) -> dict[str, Any]:
        value: Any
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            if name == "GetAtt":
                value = str(value).split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:
            value = loader.construct_mapping(cast(yaml.MappingNode, node), deep=True)
        return {key: value}

    return construct


for _function in (*_FUNCTIONS, "Ref", "Condition"):
    _TemplateLoader.add_constructor(f"!{_function}", _intrinsic(_function))


class CloudFormationCollector:
    def __init__(self, path: Path, collected_at: datetime | None = None) -> None:
        self._path = path
        self._collected_at = collected_at

    def collect(self) -> Snapshot:
        try:
            content = self._path.read_bytes()
        except OSError as error:
            raise CollectionError(f"cannot read {self._path}: {error.strerror}") from error
        try:
            if len(content) > MAX_BYTES:
                raise CollectionError(f"larger than {MAX_BYTES // (1024 * 1024)} MB")
            document = _load(content, as_json=self._path.suffix.lower() == ".json")
            estate = _read(document, application=self._path.stem)
            return to_snapshot(
                estate,
                source=f"cloudformation:{self._path.name}",
                collected_at=self._collected_at or datetime.now(UTC),
            )
        except CollectionError as error:
            raise CollectionError(f"invalid template {self._path}: {error}") from error


def _load(content: bytes, as_json: bool) -> Any:
    return safe_json.load(content) if as_json else safe_yaml.load(content, _TemplateLoader)


def _read(document: Any, application: str) -> Estate:
    template = _mapping(document, "template")
    if "Resources" not in template:
        raise CollectionError("Resources: is missing")
    resources = {
        key: _mapping(value, f"Resources.{key}")
        for key, value in _mapping(template["Resources"], "Resources").items()
    }
    reader = _Reader(frozenset(resources))
    typed: dict[str, tuple[str, dict[str, Any]]] = {}
    detectors: list[dict[str, Any]] = []
    for key, resource in resources.items():
        resource_type = resource.get("Type")
        if not isinstance(resource_type, str):
            raise CollectionError(f"Resources.{key}.Type: must be text")
        reader.read(key, resource_type, resource.get("Properties"))
        properties = resource.get("Properties")
        typed[key] = (
            resource_type,
            cast(dict[str, Any], properties) if isinstance(properties, dict) else {},
        )
        if resource_type == "AWS::S3::Bucket":
            reader.bucket_arns.append((key, policies.bucket_arn(key, typed[key][1])))
        if resource_type == DETECTOR:
            detectors.append(resource)
    gaps = [*reader.gaps]
    if "Transform" in template:
        gaps.append(CollectionGap(scope="template", reason=TRANSFORM))
    protected, reason = _ai_protection(detectors)
    for agent in reader.agents:
        model = f"model/{agent.key}"
        gaps.append(CollectionGap(scope=f"{model}.request_logging", reason=NO_INVOCATION_LOGGING))
        if protected is None:
            gaps.append(CollectionGap(scope=f"{model}.threat_protection", reason=reason))
    return Estate(
        application=application,
        agents=tuple(replace(agent, model_threat_protection=protected) for agent in reader.agents),
        knowledge_bases=tuple(reader.knowledge_bases),
        data_sources=tuple(reader.data_sources),
        guardrails=tuple(reader.guardrails),
        functions=tuple(reader.functions),
        roles=tuple(reader.roles),
        role_policies=policies.role_policies(typed, tuple(reader.roles)),
        function_policies=policies.function_policies(typed),
        bucket_arns=tuple(reader.bucket_arns),
        gaps=tuple(gaps),
    )


class _Reader:
    def __init__(self, keys: frozenset[str]) -> None:
        self.keys = keys
        self.agents: list[BedrockAgent] = []
        self.knowledge_bases: list[BedrockKnowledgeBase] = []
        self.data_sources: list[BedrockDataSource] = []
        self.guardrails: list[BedrockGuardrail] = []
        self.functions: list[LambdaFunction] = []
        self.roles: list[IamRole] = []
        self.bucket_arns: list[tuple[str, Arn]] = []
        self.gaps: list[CollectionGap] = []

    def read(self, key: str, resource_type: str, properties: Any) -> None:
        location = f"Resources.{key}.Properties"
        match resource_type:
            case "AWS::Bedrock::Agent":
                self.agents.append(self.agent(key, _mapping(properties, location), location))
            case "AWS::Bedrock::KnowledgeBase":
                name = _name(_mapping(properties, location).get("Name"), key)
                self.knowledge_bases.append(
                    BedrockKnowledgeBase(key, name, policies.knowledge_base_arn(key))
                )
            case "AWS::Bedrock::DataSource":
                self.data_sources.append(
                    self.data_source(key, _mapping(properties, location), location)
                )
            case "AWS::Bedrock::Guardrail":
                prompt_filter = _prompt_attack_filter(_mapping(properties, location), location)
                self.guardrails.append(BedrockGuardrail(key, prompt_filter))
            case "AWS::Lambda::Function":
                fields = _mapping(properties, location)
                role = self.ref(fields.get("Role"), f"{location}.Role")
                self.functions.append(
                    LambdaFunction(key, role, arn=policies.function_arn(key, fields))
                )
            case "AWS::IAM::Role":
                name = _name(_mapping(properties, location).get("RoleName"), key)
                self.roles.append(IamRole(key, name))
            case _ if resource_type in _AGENTCORE_PREFIXES:
                scope = f"{_AGENTCORE_PREFIXES[resource_type]}/{key}"
                self.gaps.append(CollectionGap(scope=scope, reason=AGENTCORE_NOT_READ))
            case _:
                pass

    def ref(self, value: Any, location: str) -> Ref | None:
        """A literal id or ARN, a resource of this template, or a value set at deployment."""
        if value is None:
            return None
        if isinstance(value, str):
            return Ref.external(value) if value else None
        if not _is_intrinsic(value):
            raise CollectionError(f"{location}: must be text or a reference")
        function, argument = next(iter(cast(dict[str, Any], value).items()))
        if function == "Ref" and argument in self.keys:
            return Ref.key(argument)
        if function == "Fn::GetAtt" and isinstance(argument, str):
            argument = argument.split(".", 1)
        if function == "Fn::GetAtt" and isinstance(argument, list):
            target = cast(list[Any], argument)
            if len(target) == 2 and target[0] in self.keys:
                return Ref.key(str(target[0]))
        return Ref.unresolved()

    def agent(self, key: str, properties: dict[str, Any], location: str) -> BedrockAgent:
        guardrail = properties.get("GuardrailConfiguration")
        if guardrail is None:
            guardrail_ref = None
        elif _is_intrinsic(guardrail):
            guardrail_ref = Ref.unresolved()
        else:
            identifier = _mapping(guardrail, f"{location}.GuardrailConfiguration").get(
                "GuardrailIdentifier"
            )
            guardrail_ref = (
                self.ref(identifier, f"{location}.GuardrailConfiguration.GuardrailIdentifier")
                or Ref.unresolved()
            )

        groups = _entries(properties.get("ActionGroups"), f"{location}.ActionGroups")
        action_groups = None
        if groups is not None:
            action_groups = tuple(
                group
                for index, entry in enumerate(groups)
                if (group := self.action_group(entry, index, f"{location}.ActionGroups[{index}]"))
            )

        bases = _entries(properties.get("KnowledgeBases"), f"{location}.KnowledgeBases")
        knowledge_bases = None
        if bases is not None:
            knowledge_bases = tuple(
                self.ref(entry.get("KnowledgeBaseId"), f"{location}.KnowledgeBases[{index}]")
                or Ref.unresolved()
                for index, entry in enumerate(bases)
                if entry.get("KnowledgeBaseState") != "DISABLED"
            )

        model = properties.get("FoundationModel")
        return BedrockAgent(
            key=key,
            name=_name(properties.get("AgentName"), key),
            model=self.ref(model, f"{location}.FoundationModel"),
            model_arn=policies.model_arn(model) if isinstance(model, str) and model else None,
            role=self.ref(
                properties.get("AgentResourceRoleArn"), f"{location}.AgentResourceRoleArn"
            ),
            guardrail=guardrail_ref,
            action_groups=action_groups,
            knowledge_bases=knowledge_bases,
            has_collaborators=bool(properties.get("AgentCollaborators")),
            memory_types=_memory_types(
                properties.get("MemoryConfiguration"), f"{location}.MemoryConfiguration"
            ),
        )

    def action_group(self, entry: dict[str, Any], index: int, location: str) -> ActionGroup | None:
        # AWS documents no default for the state, so a group without one counts as enabled.
        if entry.get("ActionGroupState") == "DISABLED":
            return None
        signature = entry.get("ParentActionGroupSignature")
        if signature == USER_INPUT:
            return None
        name = _name(entry.get("ActionGroupName"), f"action-group-{index}")
        if signature == CODE_INTERPRETER:
            return ActionGroup(name, signature=signature)

        executor = entry.get("ActionGroupExecutor")
        returns_control = False
        function = None
        if _is_intrinsic(executor):
            function = Ref.unresolved()
        elif executor is not None:
            executor = _mapping(executor, f"{location}.ActionGroupExecutor")
            returns_control = executor.get("CustomControl") == "RETURN_CONTROL"
            function = self.ref(executor.get("Lambda"), f"{location}.ActionGroupExecutor.Lambda")

        approval = None
        if "FunctionSchema" in entry and not returns_control:
            approval = _approval(entry["FunctionSchema"], f"{location}.FunctionSchema")
        return ActionGroup(
            name,
            signature=signature if isinstance(signature, str) else None,
            approval=approval,
            executor=function,
            returns_control=returns_control,
        )

    def data_source(self, key: str, properties: dict[str, Any], location: str) -> BedrockDataSource:
        knowledge_base = self.ref(properties.get("KnowledgeBaseId"), f"{location}.KnowledgeBaseId")
        configuration = properties.get("DataSourceConfiguration")
        source_type: str | None = None
        hosts: tuple[str, ...] = ()
        bucket = None
        bucket_arn = None
        if configuration is not None and not _is_intrinsic(configuration):
            location = f"{location}.DataSourceConfiguration"
            configuration = _mapping(configuration, location)
            kind = configuration.get("Type")
            source_type = kind if isinstance(kind, str) else None
            if source_type == MANAGED_CONNECTOR:
                source_type, hosts, bucket, bucket_arn = self.managed_connector(
                    configuration.get("ManagedKnowledgeBaseConnectorConfiguration"),
                    f"{location}.ManagedKnowledgeBaseConnectorConfiguration",
                )
            else:
                hosts = _seed_hosts(configuration.get("WebConfiguration"))
                s3 = configuration.get("S3Configuration")
                if isinstance(s3, dict):
                    bucket = self.ref(
                        cast(dict[str, Any], s3).get("BucketArn"),
                        f"{location}.S3Configuration.BucketArn",
                    )
        return BedrockDataSource(
            key=key,
            name=_name(properties.get("Name"), key),
            knowledge_base=knowledge_base or Ref.unresolved(),
            source_type=source_type,
            hosts=hosts,
            bucket=bucket,
            bucket_arn=bucket_arn,
        )

    def managed_connector(
        self, configuration: Any, location: str
    ) -> tuple[str | None, tuple[str, ...], Ref | None, Arn | None]:
        """The type that a connector of a managed knowledge base maps like, its hosts and bucket.

        ConnectorParameters is free JSON that CloudFormation hands to the API unchanged, so its keys
        are the API's camelCase ones, the same that wardscape collect bedrock reads. A type that is
        set at deployment gives None, as for any other data source.
        """
        if _is_intrinsic(configuration):
            return None, (), None, None
        parameters = _mapping(configuration, location).get("ConnectorParameters")
        location = f"{location}.ConnectorParameters"
        if _is_intrinsic(parameters):
            return None, (), None, None
        parameters = _mapping(parameters, location)
        connector = parameters.get("type")
        if _is_intrinsic(connector):
            return None, (), None, None
        source_type = managed_source_type(connector)
        connection = parameters.get("connectionConfiguration")
        location = f"{location}.connectionConfiguration"
        if _is_intrinsic(connection):
            return source_type, (), None, None
        connection = _mapping(connection, location)
        urls = [*_list(connection.get("seedUrls")), *_list(connection.get("siteMapUrls"))]
        name = connection.get("bucketName")
        bucket = self.ref(name, f"{location}.bucketName")
        bucket_arn = policies.bucket_name_arn(name) if isinstance(name, str) and name else None
        return source_type, hosts_of(urls), bucket, bucket_arn


def _approval(schema: Any, location: str) -> Approval | None:
    """Whether a person confirms the calls of the functions in a function schema."""
    if _is_intrinsic(schema):
        return None
    functions = _entries(_mapping(schema, location).get("Functions"), f"{location}.Functions")
    if functions is None:
        return None
    return approval_of([function.get("RequireConfirmation") for function in functions])


def _prompt_attack_filter(properties: dict[str, Any], location: str) -> bool | None:
    """Whether a guardrail blocks prompt attacks in the input. None when deployment decides."""
    policy = properties.get("ContentPolicyConfig")
    if policy is None:
        return False
    if _is_intrinsic(policy):
        return None
    filters = _entries(
        _mapping(policy, f"{location}.ContentPolicyConfig").get("FiltersConfig"),
        f"{location}.ContentPolicyConfig.FiltersConfig",
    )
    if filters is None:
        return None
    result: bool | None = False
    for entry in filters:
        names = ("Type", "InputStrength", "InputEnabled", "InputAction")
        fields = [entry.get(name) for name in names]
        if any(_is_intrinsic(value) for value in fields):
            result = None
            continue
        kind, strength, enabled, action = fields
        if kind != "PROMPT_ATTACK":
            continue
        if strength in {"LOW", "MEDIUM", "HIGH"} and enabled is not False and action != "NONE":
            return True
    return result


def _ai_protection(detectors: list[dict[str, Any]]) -> tuple[bool | None, str]:
    """Whether the template's GuardDuty detector runs AI Protection, or why it is not known.

    An account has one detector per region and a template deploys to one region, so a detector in
    the template is the one that watches its agents. A detector of unexpected shape gives a reason,
    never an error: it is not a Bedrock resource, and the rest of the template is still read.
    """
    if not detectors:
        return None, NO_DETECTOR
    if len(detectors) > 1:
        return None, SEVERAL_DETECTORS
    resource = detectors[0]
    properties = resource.get("Properties")
    if "Condition" in resource or _is_intrinsic(properties):
        return None, UNRESOLVED
    if not isinstance(properties, dict):
        return None, DETECTOR_ODD
    fields = cast(dict[str, Any], properties)
    enable = fields.get("Enable")
    if _is_intrinsic(enable):
        return None, UNRESOLVED
    # CloudFormation also takes the text "true" or "false" for a Boolean.
    if isinstance(enable, str) and enable.lower() in {"true", "false"}:
        enable = enable.lower() == "true"
    if not isinstance(enable, bool):
        return None, DETECTOR_ODD
    if not enable:
        return False, ""
    features = fields.get("Features")
    if _is_intrinsic(features):
        return None, UNRESOLVED
    if features is not None and not isinstance(features, list):
        return None, DETECTOR_ODD
    states: set[Any] = set()
    for entry in _list(features):
        if _is_intrinsic(entry):
            return None, UNRESOLVED
        if not isinstance(entry, dict):
            return None, DETECTOR_ODD
        feature = cast(dict[str, Any], entry)
        name, status = feature.get("Name"), feature.get("Status")
        if _is_intrinsic(name) or (name == "AI_PROTECTION" and _is_intrinsic(status)):
            return None, UNRESOLVED
        if name == "AI_PROTECTION":
            states.add(status)
    if not states:
        # AWS does not say which features a new detector turns on.
        return None, NO_AI_PROTECTION
    if states == {"ENABLED"}:
        return True, ""
    if states == {"DISABLED"}:
        return False, ""
    return None, DETECTOR_ODD


def _seed_hosts(configuration: Any) -> tuple[str, ...]:
    """The host names of the seed URLs of a web crawler."""
    try:
        seeds = configuration["SourceConfiguration"]["UrlConfiguration"]["SeedUrls"]
    except (KeyError, TypeError):
        return ()
    if not isinstance(seeds, list):
        return ()
    return hosts_of(
        cast(dict[str, Any], seed).get("Url")
        for seed in cast(list[Any], seeds)
        if isinstance(seed, dict)
    )


def _list(value: Any) -> list[Any]:
    """The items of a list. Empty if the value is no list, such as a function set at deployment."""
    return cast(list[Any], value) if isinstance(value, list) else []


def _is_intrinsic(value: Any) -> bool:
    if not isinstance(value, dict) or len(cast(dict[Any, Any], value)) != 1:
        return False
    key = next(iter(cast(dict[Any, Any], value)))
    return isinstance(key, str) and (key in {"Ref", "Condition"} or key.startswith("Fn::"))


def _entries(value: Any, location: str) -> list[dict[str, Any]] | None:
    """The mappings of a list. None if the list or one of its entries is set at deployment."""
    if value is None:
        return []
    if _is_intrinsic(value):
        return None
    if not isinstance(value, list):
        raise CollectionError(f"{location}: must be a list")
    items = cast(list[Any], value)
    if any(_is_intrinsic(item) for item in items):
        return None
    return [_mapping(item, f"{location}[{index}]") for index, item in enumerate(items)]


def _memory_types(configuration: Any, location: str) -> tuple[str, ...] | None:
    """The memory types that an agent enables. None if they are set at deployment.

    The API requires the types in a memory configuration, so a configuration without them leaves
    to deployment what the agent keeps.
    """
    if configuration is None:
        return ()
    if _is_intrinsic(configuration):
        return None
    types = _mapping(configuration, location).get("EnabledMemoryTypes")
    if types is None or _is_intrinsic(types):
        return None
    if not isinstance(types, list):
        raise CollectionError(f"{location}.EnabledMemoryTypes: must be a list")
    items = cast(list[Any], types)
    if not all(isinstance(item, str) for item in items):
        return None
    return tuple(cast(list[str], items))


def _name(value: Any, fallback: str) -> str:
    return value if isinstance(value, str) and value else fallback


def _mapping(value: Any, location: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise CollectionError(f"{location}: must be a mapping")
    mapping = cast(dict[Any, Any], value)
    if not all(isinstance(key, str) for key in mapping):
        raise CollectionError(f"{location}: keys must be text")
    return cast(dict[str, Any], mapping)
