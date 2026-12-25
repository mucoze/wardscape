import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest

from wardscape.collectors import bedrock
from wardscape.collectors.base import CollectionError
from wardscape.collectors.cloudformation import (
    AGENTCORE_NOT_READ,
    DETECTOR_ODD,
    MAX_BYTES,
    NO_AI_PROTECTION,
    NO_DETECTOR,
    NO_INVOCATION_LOGGING,
    SEVERAL_DETECTORS,
    TRANSFORM,
    CloudFormationCollector,
)
from wardscape.collectors.iam import Reason
from wardscape.engine import analyze
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    AccessLevel,
    AgentMemory,
    Approval,
    ExternalInput,
    KnowledgeSource,
    ModelDeployment,
    Node,
    Tool,
    ToolEffect,
    ToolOrigin,
    Trust,
)
from wardscape.model.snapshot import CollectionGap, Snapshot

EXAMPLE = Path(__file__).parents[2] / "examples" / "bedrock-assistant"
GOLDEN = Path(__file__).parents[1] / "golden" / "bedrock-assistant.json"
WHEN = datetime(2026, 1, 1, tzinfo=UTC)
CANARY = "CANARY-7f3a"


def collect(tmp_path: Path, resources: dict[str, Any], **template: Any) -> Snapshot:
    path = tmp_path / "app.json"
    path.write_text(json.dumps({"Resources": resources, **template}))
    return CloudFormationCollector(path, WHEN).collect()


def collect_template(resources: dict[str, Any]) -> Snapshot:
    with tempfile.TemporaryDirectory() as directory:
        return collect(Path(directory), resources)


def collect_error(tmp_path: Path, content: str, name: str = "app.yaml") -> str:
    path = tmp_path / name
    path.write_text(content)
    with pytest.raises(CollectionError) as error:
        CloudFormationCollector(path, WHEN).collect()
    return str(error.value)


def agent(**properties: Any) -> dict[str, Any]:
    return {"Type": "AWS::Bedrock::Agent", "Properties": {"AgentName": "helper", **properties}}


def node(snapshot: Snapshot, node_id: str) -> Node:
    return next(item for item in snapshot.nodes if item.id == node_id)


def edges(snapshot: Snapshot, kind: EdgeKind) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in snapshot.edges if edge.kind is kind}


def invoke(snapshot: Snapshot, tool: str) -> Edge:
    return next(edge for edge in snapshot.edges if edge.target == f"tool/Helper/{tool}")


def origin(snapshot: Snapshot, tool: str) -> ToolOrigin | None:
    found = node(snapshot, f"tool/Helper/{tool}")
    assert isinstance(found, Tool)
    return found.origin


def gap(scope: str, reason: str) -> CollectionGap:
    return CollectionGap(scope=scope, reason=reason)


def functions(*confirmations: str | None) -> dict[str, Any]:
    return {
        "Functions": [
            {"Name": f"f{index}", **({"RequireConfirmation": value} if value else {})}
            for index, value in enumerate(confirmations)
        ]
    }


# The example


def test_example_matches_the_golden_file() -> None:
    """After an intended change, regenerate the file with:

    uv run wardscape collect cloudformation examples/bedrock-assistant/template.yaml \\
        -o tests/golden/bedrock-assistant.json
    """
    actual = CloudFormationCollector(EXAMPLE / "template.yaml", WHEN).collect()
    expected = json.loads(GOLDEN.read_text())
    expected.pop("collected_at")
    assert actual.model_dump(mode="json", exclude={"collected_at"}) == expected


def test_json_and_yaml_templates_give_the_same_snapshot() -> None:
    from_yaml = CloudFormationCollector(EXAMPLE / "template.yaml", WHEN).collect()
    from_json = CloudFormationCollector(EXAMPLE / "template.json", WHEN).collect()
    assert from_yaml.model_copy(update={"source": ""}) == from_json.model_copy(
        update={"source": ""}
    )


# Agents, models and identities


def test_agent_belongs_to_the_application_and_has_gaps_for_what_is_not_stated(
    tmp_path: Path,
) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(FoundationModel="vendor.model-v1")})
    assert edges(snapshot, EdgeKind.CONTAINS) == {("app/app", "agent/Helper")}
    assert edges(snapshot, EdgeKind.USES_MODEL) == {("agent/Helper", "model/Helper")}
    assert node(snapshot, "model/Helper").name == "vendor.model-v1 for helper"
    for field in ("users", "inputs", "identity"):
        assert gap(f"agent/Helper.{field}", bedrock.NOT_STATED) in snapshot.gaps
    assert all(item.provenance == "declared" for item in [*snapshot.nodes, *snapshot.edges])
    assert snapshot.source == "cloudformation:app.json"


def test_a_name_set_at_deployment_falls_back_to_the_logical_id(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(AgentName={"Fn::Sub": "${Env}-helper"})})
    assert node(snapshot, "agent/Helper").name == "Helper"


def test_model_set_at_deployment_is_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(FoundationModel={"Ref": "Model"})})
    assert gap("agent/Helper.models", bedrock.UNRESOLVED) in snapshot.gaps
    assert node(snapshot, "model/Helper").name == "helper model"


def test_role_outside_the_template_is_named_without_the_account(tmp_path: Path) -> None:
    role = "arn:aws:iam::123456789012:role/service/helper-role"
    snapshot = collect(tmp_path, {"Helper": agent(AgentResourceRoleArn=role)})
    assert edges(snapshot, EdgeKind.RUNS_AS) == {("agent/Helper", "identity/helper-role")}
    assert "123456789012" not in snapshot.model_dump_json()
    assert gap("identity/helper-role.roles", bedrock.NOT_STATED) in snapshot.gaps


def test_role_set_at_deployment_is_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(AgentResourceRoleArn={"Ref": "RoleArn"})})
    assert gap("agent/Helper.identity", bedrock.UNRESOLVED) in snapshot.gaps
    assert edges(snapshot, EdgeKind.RUNS_AS) == set()


def test_collaborators_are_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(AgentCollaborators=[{"CollaboratorName": "x"}])})
    assert gap("agent/Helper.delegates_to", bedrock.COLLABORATORS_NOT_READ) in snapshot.gaps


# Memory. Intent: docs/specs/mcp-delegation-memory.md item 8, an agent whose memory is not known
# has a gap, and one that keeps session summaries has that memory; neither reads as no memory.

SESSION_SUMMARIES = {
    "EnabledMemoryTypes": ["SESSION_SUMMARY"],
    "StorageDays": 30,
    "SessionSummaryConfiguration": {"MaxRecentSessions": 5},
}


def memory_gaps(snapshot: Snapshot) -> dict[str, str]:
    return {
        item.scope: item.reason
        for item in snapshot.gaps
        if item.scope.endswith((".reads_memory", ".writes_memory"))
    }


def test_session_summaries_are_memory_that_the_agent_writes_and_reads(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(MemoryConfiguration=SESSION_SUMMARIES)})
    memory = node(snapshot, "memory/Helper")
    assert isinstance(memory, AgentMemory)
    assert memory.name == "helper memory"
    assert memory.retention_limited is True
    # The caller's memoryId decides whose sessions share the summaries, so the scope is open.
    assert memory.scope is None
    assert gap("memory/Helper.scope", bedrock.MEMORY_ID) in snapshot.gaps
    assert edges(snapshot, EdgeKind.READS_MEMORY) == {("agent/Helper", "memory/Helper")}
    assert edges(snapshot, EdgeKind.WRITES_MEMORY) == {("agent/Helper", "memory/Helper")}
    assert memory_gaps(snapshot) == {}


def test_agent_without_a_memory_configuration_keeps_nothing_between_sessions(
    tmp_path: Path,
) -> None:
    snapshot = collect(tmp_path, {"Helper": agent()})
    assert not any(isinstance(item, AgentMemory) for item in snapshot.nodes)
    assert memory_gaps(snapshot) == {}


@pytest.mark.parametrize(
    "configuration",
    [
        {"Fn::If": ["KeepMemory", SESSION_SUMMARIES, {"Ref": "AWS::NoValue"}]},
        {"EnabledMemoryTypes": {"Ref": "MemoryTypes"}},
        {"EnabledMemoryTypes": [{"Ref": "MemoryType"}]},
        {"StorageDays": 30},
    ],
    ids=["condition", "list parameter", "type parameter", "no types"],
)
def test_memory_set_at_deployment_is_a_gap(tmp_path: Path, configuration: Any) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(MemoryConfiguration=configuration)})
    assert memory_gaps(snapshot) == {
        "agent/Helper.reads_memory": bedrock.UNRESOLVED,
        "agent/Helper.writes_memory": bedrock.UNRESOLVED,
    }
    assert not any(isinstance(item, AgentMemory) for item in snapshot.nodes)
    assert analyze(snapshot).memory_unjudged_agents == ("agent/Helper",)


def test_memory_type_that_is_not_mapped_is_a_gap(tmp_path: Path) -> None:
    configuration = {"EnabledMemoryTypes": ["SESSION_SUMMARY", "EPISODIC"]}
    snapshot = collect(tmp_path, {"Helper": agent(MemoryConfiguration=configuration)})
    assert memory_gaps(snapshot) == {
        "agent/Helper.reads_memory": bedrock.UNKNOWN_MEMORY_TYPE,
        "agent/Helper.writes_memory": bedrock.UNKNOWN_MEMORY_TYPE,
    }
    # The summaries are still known memory of the agent.
    assert edges(snapshot, EdgeKind.READS_MEMORY) == {("agent/Helper", "memory/Helper")}


def test_memory_types_that_are_not_a_list_are_rejected_without_their_value(
    tmp_path: Path,
) -> None:
    template = {"Resources": {"Helper": agent(MemoryConfiguration={"EnabledMemoryTypes": CANARY})}}
    message = collect_error(tmp_path, json.dumps(template), "app.json")
    assert "MemoryConfiguration.EnabledMemoryTypes: must be a list" in message
    assert CANARY not in message


def test_transform_is_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {}, Transform="AWS::Serverless-2016-10-31")
    assert gap("template", TRANSFORM) in snapshot.gaps


# AgentCore resources, which the template collector does not read


@pytest.mark.parametrize(
    ("resource_type", "scope"),
    [
        ("AWS::BedrockAgentCore::Runtime", "agent/Support"),
        ("AWS::BedrockAgentCore::Gateway", "gateway/Support"),
        ("AWS::BedrockAgentCore::GatewayTarget", "tool/Support"),
    ],
)
def test_agentcore_resource_is_a_gap(tmp_path: Path, resource_type: str, scope: str) -> None:
    snapshot = collect(tmp_path, {"Support": {"Type": resource_type, "Properties": {}}})
    assert snapshot.gaps == (gap(scope, AGENTCORE_NOT_READ),)
    assert [item.id for item in snapshot.nodes] == ["app/app"]


def test_runtime_gateway_and_targets_each_give_a_gap(tmp_path: Path) -> None:
    resources = {
        "Support": {"Type": "AWS::BedrockAgentCore::Runtime"},
        "Crm": {"Type": "AWS::BedrockAgentCore::Gateway"},
        "Lookup": {
            "Type": "AWS::BedrockAgentCore::GatewayTarget",
            "Properties": {"GatewayIdentifier": {"Ref": "Crm"}},
        },
        "Update": {
            "Type": "AWS::BedrockAgentCore::GatewayTarget",
            "Properties": {"GatewayIdentifier": {"Ref": "Crm"}},
        },
    }
    snapshot = collect(tmp_path, resources)
    assert {item.scope for item in snapshot.gaps} == {
        "agent/Support",
        "gateway/Crm",
        "tool/Lookup",
        "tool/Update",
    }


def test_agent_beside_a_runtime_is_collected_and_the_runtime_is_a_gap(tmp_path: Path) -> None:
    resources = {
        "Helper": agent(FoundationModel="vendor.model-v1"),
        "Support": {"Type": "AWS::BedrockAgentCore::Runtime"},
    }
    snapshot = collect(tmp_path, resources)
    assert edges(snapshot, EdgeKind.CONTAINS) == {("app/app", "agent/Helper")}
    assert gap("agent/Support", AGENTCORE_NOT_READ) in snapshot.gaps
    assert gap("agent/Helper.users", bedrock.NOT_STATED) in snapshot.gaps


# Guardrails


def guardrail(**content_filter: Any) -> dict[str, Any]:
    entry = {"Type": "PROMPT_ATTACK", "InputStrength": "HIGH", "OutputStrength": "NONE"}
    return {
        "Type": "AWS::Bedrock::Guardrail",
        "Properties": {"ContentPolicyConfig": {"FiltersConfig": [{**entry, **content_filter}]}},
    }


@pytest.mark.parametrize(
    ("content_filter", "expected"),
    [
        ({}, True),
        ({"InputStrength": "LOW"}, True),
        ({"InputStrength": "NONE"}, False),
        ({"InputEnabled": False}, False),
        ({"InputAction": "NONE"}, False),
        ({"Type": "HATE"}, False),
        ({"InputStrength": {"Ref": "Strength"}}, None),
    ],
)
def test_prompt_attack_filter_of_a_guardrail_in_the_template(
    tmp_path: Path, content_filter: dict[str, Any], expected: bool | None
) -> None:
    configuration = {"GuardrailIdentifier": {"Fn::GetAtt": ["Rail", "GuardrailId"]}}
    snapshot = collect(
        tmp_path,
        {
            "Rail": guardrail(**content_filter),
            "Helper": agent(GuardrailConfiguration=configuration),
        },
    )
    model = node(snapshot, "model/Helper")
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is expected


def test_agent_without_a_guardrail_has_no_filter(tmp_path: Path) -> None:
    model = node(collect(tmp_path, {"Helper": agent()}), "model/Helper")
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is False


def test_guardrail_without_a_content_policy_has_no_filter(tmp_path: Path) -> None:
    configuration = {"GuardrailIdentifier": {"Ref": "Rail"}}
    resources = {
        "Rail": {"Type": "AWS::Bedrock::Guardrail", "Properties": {"Name": "rail"}},
        "Helper": agent(GuardrailConfiguration=configuration),
    }
    model = node(collect(tmp_path, resources), "model/Helper")
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is False


def test_guardrail_outside_the_template_is_unknown(tmp_path: Path) -> None:
    configuration = {"GuardrailIdentifier": "abcdefghij12", "GuardrailVersion": "1"}
    snapshot = collect(tmp_path, {"Helper": agent(GuardrailConfiguration=configuration)})
    model = node(snapshot, "model/Helper")
    assert isinstance(model, ModelDeployment)
    assert model.prompt_attack_filter is None
    assert gap("agent/Helper.guardrail", bedrock.OUTSIDE) in snapshot.gaps


# Action groups


@pytest.mark.parametrize(
    ("confirmations", "expected"),
    [
        (("ENABLED", "ENABLED"), Approval.HUMAN),
        (("ENABLED", "DISABLED"), Approval.SOME_CALLS),
        (("DISABLED", None), Approval.NONE),
    ],
)
def test_confirmation_of_functions_is_the_approval(
    tmp_path: Path, confirmations: tuple[str | None, ...], expected: Approval
) -> None:
    group = {"ActionGroupName": "act", "FunctionSchema": functions(*confirmations)}
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    assert invoke(snapshot, "act").approval is expected
    for field in ("reads", "writes", "sends_to"):
        assert gap(f"tool/Helper/act.{field}", bedrock.NOT_STATED) in snapshot.gaps


def test_approval_of_an_api_schema_is_unknown(tmp_path: Path) -> None:
    group = {"ActionGroupName": "act", "ApiSchema": {"Payload": "{}"}}
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    assert invoke(snapshot, "act").approval is None


def test_returned_control_is_run_by_the_application(tmp_path: Path) -> None:
    group = {
        "ActionGroupName": "act",
        "ActionGroupExecutor": {"CustomControl": "RETURN_CONTROL"},
        "FunctionSchema": functions("ENABLED"),
    }
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    assert invoke(snapshot, "act").approval is None
    assert gap("tool/Helper/act.identity", bedrock.APPLICATION_RUNS_CALLS) in snapshot.gaps
    assert origin(snapshot, "act") is ToolOrigin.APPLICATION


def test_tool_runs_as_the_role_of_its_function(tmp_path: Path) -> None:
    group = {
        "ActionGroupName": "act",
        "ActionGroupExecutor": {"Lambda": {"Fn::GetAtt": "Handler.Arn"}},
    }
    resources = {
        "ToolRole": {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "tool-role"}},
        "Handler": {
            "Type": "AWS::Lambda::Function",
            "Properties": {"Role": {"Fn::GetAtt": ["ToolRole", "Arn"]}},
        },
        "Helper": agent(ActionGroups=[group]),
    }
    snapshot = collect(tmp_path, resources)
    assert ("tool/Helper/act", "identity/ToolRole") in edges(snapshot, EdgeKind.RUNS_AS)
    assert node(snapshot, "identity/ToolRole").name == "tool-role"
    assert origin(snapshot, "act") is ToolOrigin.APPLICATION
    assert not any(item.scope == "tool/Helper/act.origin" for item in snapshot.gaps)


@pytest.mark.parametrize(
    ("executor", "reason"),
    [
        ({"Lambda": "arn:aws:lambda:eu-west-1:123456789012:function:other"}, bedrock.OUTSIDE),
        ({"Lambda": {"Fn::ImportValue": "Handler"}}, bedrock.UNRESOLVED),
        (None, bedrock.NOT_STATED),
    ],
)
def test_tool_whose_function_is_not_in_the_template_has_identity_and_origin_gaps(
    tmp_path: Path, executor: dict[str, Any] | None, reason: str
) -> None:
    group: dict[str, Any] = {"ActionGroupName": "act"}
    if executor is not None:
        group["ActionGroupExecutor"] = executor
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    assert gap("tool/Helper/act.identity", reason) in snapshot.gaps
    assert gap("tool/Helper/act.origin", reason) in snapshot.gaps
    assert origin(snapshot, "act") is None


def test_code_interpreter_runs_code_with_unknown_limits(tmp_path: Path) -> None:
    group = {"ActionGroupName": "code", "ParentActionGroupSignature": "AMAZON.CodeInterpreter"}
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    tool = node(snapshot, "tool/Helper/code")
    assert isinstance(tool, Tool)
    assert tool.effect is ToolEffect.CODE_EXECUTION
    assert tool.file_access is None
    assert tool.network_access is None
    assert invoke(snapshot, "code").approval is None
    assert not any(item.scope == "tool/Helper/code.identity" for item in snapshot.gaps)
    assert tool.origin is ToolOrigin.PLATFORM


@pytest.mark.parametrize(
    "group",
    [
        {"ActionGroupName": "off", "ActionGroupState": "DISABLED"},
        {"ActionGroupName": "ask", "ParentActionGroupSignature": "AMAZON.UserInput"},
    ],
)
def test_disabled_groups_and_user_input_add_no_tool(tmp_path: Path, group: dict[str, Any]) -> None:
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=[group])})
    assert edges(snapshot, EdgeKind.CAN_INVOKE) == set()


def test_action_groups_set_at_deployment_are_a_gap(tmp_path: Path) -> None:
    groups = {"Fn::If": ["Prod", "GroupsA", "GroupsB"]}
    snapshot = collect(tmp_path, {"Helper": agent(ActionGroups=groups)})
    assert gap("agent/Helper.tools", bedrock.UNRESOLVED) in snapshot.gaps


# Knowledge bases and data sources


def knowledge_base() -> dict[str, Any]:
    return {"Type": "AWS::Bedrock::KnowledgeBase", "Properties": {"Name": "docs"}}


def data_source(configuration: Any, base: Any = None) -> dict[str, Any]:
    return {
        "Type": "AWS::Bedrock::DataSource",
        "Properties": {
            "Name": "feed",
            "KnowledgeBaseId": base or {"Ref": "Docs"},
            "DataSourceConfiguration": configuration,
        },
    }


def test_agent_retrieves_from_enabled_knowledge_bases(tmp_path: Path) -> None:
    bases = [
        {"KnowledgeBaseId": {"Fn::GetAtt": ["Docs", "KnowledgeBaseId"]}},
        {"KnowledgeBaseId": "ABCDEFGHIJ", "KnowledgeBaseState": "DISABLED"},
    ]
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Helper": agent(KnowledgeBases=bases)})
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == {("agent/Helper", "index/Docs")}
    assert gap("index/Docs.content", bedrock.NOT_STATED) in snapshot.gaps


def test_knowledge_base_outside_the_template_is_a_gap(tmp_path: Path) -> None:
    bases = [{"KnowledgeBaseId": "ABCDEFGHIJ"}]
    snapshot = collect(tmp_path, {"Helper": agent(KnowledgeBases=bases)})
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == {("agent/Helper", "index/ABCDEFGHIJ")}
    assert gap("index/ABCDEFGHIJ.content", bedrock.OUTSIDE) in snapshot.gaps


def test_web_data_source_is_untrusted_and_named_by_its_hosts(tmp_path: Path) -> None:
    seeds = [
        {"Url": f"https://b.example.com/path?token={CANARY}"},
        {"Url": "http://a.example.com/"},
    ]
    configuration = {
        "Type": "WEB",
        "WebConfiguration": {"SourceConfiguration": {"UrlConfiguration": {"SeedUrls": seeds}}},
    }
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Web": data_source(configuration)})
    web = node(snapshot, "input/Web")
    assert isinstance(web, ExternalInput)
    assert web.trust is Trust.UNTRUSTED
    assert web.name == "web: a.example.com, b.example.com"
    assert edges(snapshot, EdgeKind.INGESTS) == {("index/Docs", "input/Web")}
    assert CANARY not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("bucket", "store"),
    [
        ({"Fn::GetAtt": ["Bucket", "Arn"]}, "store/Bucket"),
        ("arn:aws:s3:::shared-documents", "store/shared-documents"),
        ({"Fn::ImportValue": "Bucket"}, "store/Files"),
    ],
)
def test_s3_data_source_is_a_data_store(tmp_path: Path, bucket: Any, store: str) -> None:
    configuration = {"Type": "S3", "S3Configuration": {"BucketArn": bucket}}
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket"},
        "Docs": knowledge_base(),
        "Files": data_source(configuration),
    }
    snapshot = collect(tmp_path, resources)
    assert edges(snapshot, EdgeKind.INGESTS) == {("index/Docs", store)}


def test_third_party_data_source_has_unknown_trust(tmp_path: Path) -> None:
    snapshot = collect(
        tmp_path, {"Docs": knowledge_base(), "Wiki": data_source({"Type": "CONFLUENCE"})}
    )
    wiki = node(snapshot, "input/Wiki")
    assert isinstance(wiki, ExternalInput)
    assert wiki.trust is None
    assert wiki.name == "confluence: feed"


@pytest.mark.parametrize(
    ("configuration", "reason"),
    [
        ({"Type": "CUSTOM"}, bedrock.UNKNOWN_SOURCE_TYPE),
        ({"Type": {"Ref": "SourceType"}}, bedrock.UNRESOLVED),
        ({"Fn::If": ["Prod", "SourceA", "SourceB"]}, bedrock.UNRESOLVED),
    ],
)
def test_data_source_that_is_not_collected_is_a_gap(
    tmp_path: Path, configuration: Any, reason: str
) -> None:
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Feed": data_source(configuration)})
    assert gap("index/Docs.content", reason) in snapshot.gaps
    assert edges(snapshot, EdgeKind.INGESTS) == set()


def test_data_source_of_an_unknown_knowledge_base_is_a_gap(tmp_path: Path) -> None:
    snapshot = collect(tmp_path, {"Feed": data_source({"Type": "WEB"}, {"Ref": "KbId"})})
    assert gap("datasource/Feed.knowledge_base", bedrock.UNRESOLVED) in snapshot.gaps
    assert not any(isinstance(item, KnowledgeSource) for item in snapshot.nodes)


# Data sources of managed knowledge bases


def managed(connector: Any = None, **parameters: Any) -> dict[str, Any]:
    """A data source configuration with a connector, in the API's keys that the template uses."""
    document = {"version": "1", **parameters}
    if connector is not None:
        document["type"] = connector
    return {
        "Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
        "ManagedKnowledgeBaseConnectorConfiguration": {"ConnectorParameters": document},
    }


@pytest.mark.parametrize("connector", ["WEB", "WEB_CRAWLER"])
def test_managed_web_crawler_is_untrusted_and_named_by_its_hosts(
    tmp_path: Path, connector: str
) -> None:
    connection = {
        "seedUrls": [f"https://crawler:{CANARY}@b.example.com/path?token={CANARY}"],
        "siteMapUrls": ["https://a.example.com/sitemap.xml", {"Fn::Sub": "https://${Host}/"}],
        "authType": "BASIC_AUTH",
    }
    configuration = managed(connector, connectionConfiguration=connection)
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Web": data_source(configuration)})
    web = node(snapshot, "input/Web")
    assert isinstance(web, ExternalInput)
    assert web.trust is Trust.UNTRUSTED
    assert web.name == "web: a.example.com, b.example.com"
    assert edges(snapshot, EdgeKind.INGESTS) == {("index/Docs", "input/Web")}
    assert CANARY not in snapshot.model_dump_json()


def test_managed_web_crawler_with_urls_set_at_deployment_is_named_by_the_data_source(
    tmp_path: Path,
) -> None:
    connection = {"seedUrls": {"Fn::Split": [",", {"Ref": "Urls"}]}}
    configuration = managed("WEB", connectionConfiguration=connection)
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Web": data_source(configuration)})
    web = node(snapshot, "input/Web")
    assert isinstance(web, ExternalInput)
    assert (web.name, web.trust) == ("web: feed", Trust.UNTRUSTED)


@pytest.mark.parametrize(
    ("bucket", "store"),
    [
        ({"Ref": "Bucket"}, "store/Bucket"),
        ("shared-documents", "store/shared-documents"),
        ({"Fn::Sub": "${Prefix}-documents"}, "store/Files"),
    ],
)
def test_managed_s3_connector_is_a_data_store(tmp_path: Path, bucket: Any, store: str) -> None:
    configuration = managed("S3", connectionConfiguration={"bucketName": bucket})
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket"},
        "Docs": knowledge_base(),
        "Files": data_source(configuration),
    }
    snapshot = collect(tmp_path, resources)
    assert edges(snapshot, EdgeKind.INGESTS) == {("index/Docs", store)}


@pytest.mark.parametrize(
    ("connector", "name"),
    [
        ("CONFLUENCE", "confluence: feed"),
        ("SHAREPOINT", "sharepoint: feed"),
        ("SALESFORCE", "salesforce: feed"),
        ("ONEDRIVE", "onedrive: feed"),
        ("GOOGLEDRIVE", "google drive: feed"),
        ("GOOGLE_DRIVE", "google drive: feed"),
    ],
)
def test_managed_third_party_connector_has_unknown_trust(
    tmp_path: Path, connector: str, name: str
) -> None:
    snapshot = collect(
        tmp_path, {"Docs": knowledge_base(), "Wiki": data_source(managed(connector))}
    )
    wiki = node(snapshot, "input/Wiki")
    assert isinstance(wiki, ExternalInput)
    assert (wiki.name, wiki.trust) == (name, None)


@pytest.mark.parametrize(
    ("configuration", "reason"),
    [
        (managed("BOX"), bedrock.UNKNOWN_SOURCE_TYPE),
        (managed("CUSTOM"), bedrock.UNKNOWN_SOURCE_TYPE),
        (managed(), bedrock.UNKNOWN_SOURCE_TYPE),
        ({"Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR"}, bedrock.UNKNOWN_SOURCE_TYPE),
        # ConnectorParameters holds the API's camelCase keys; a capitalised key names no connector.
        (
            {
                "Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
                "ManagedKnowledgeBaseConnectorConfiguration": {
                    "ConnectorParameters": {"Type": "WEB"}
                },
            },
            bedrock.UNKNOWN_SOURCE_TYPE,
        ),
        (managed({"Ref": "Connector"}), bedrock.UNRESOLVED),
        (managed({"Fn::If": ["Prod", "WEB", "S3"]}), bedrock.UNRESOLVED),
        (
            {
                "Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
                "ManagedKnowledgeBaseConnectorConfiguration": {
                    "ConnectorParameters": {"Fn::If": ["Prod", {"type": "WEB"}, {"type": "S3"}]}
                },
            },
            bedrock.UNRESOLVED,
        ),
        (
            {
                "Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
                "ManagedKnowledgeBaseConnectorConfiguration": {"Ref": "Connector"},
            },
            bedrock.UNRESOLVED,
        ),
    ],
)
def test_managed_connector_that_is_not_collected_is_a_gap(
    tmp_path: Path, configuration: Any, reason: str
) -> None:
    snapshot = collect(tmp_path, {"Docs": knowledge_base(), "Feed": data_source(configuration)})
    assert gap("index/Docs.content", reason) in snapshot.gaps
    assert edges(snapshot, EdgeKind.INGESTS) == set()


def test_example_with_managed_connectors_gives_the_snapshot_of_the_classic_example(
    tmp_path: Path,
) -> None:
    template = json.loads((EXAMPLE / "template.json").read_text())
    resources = template["Resources"]
    resources["ContractsIndex"]["Properties"]["KnowledgeBaseConfiguration"]["Type"] = "MANAGED"
    resources["ContractDocuments"]["Properties"]["DataSourceConfiguration"] = managed(
        "S3", connectionConfiguration={"bucketName": {"Ref": "ContractsBucket"}}
    )
    resources["MarketNews"]["Properties"]["DataSourceConfiguration"] = managed(
        "WEB",
        connectionConfiguration={
            "seedUrls": ["https://news.example.com/fleet?source=wardscape"],
            "authType": "NO_AUTH",
        },
    )
    path = tmp_path / "template.json"
    path.write_text(json.dumps(template))
    assert (
        CloudFormationCollector(path, WHEN).collect()
        == CloudFormationCollector(EXAMPLE / "template.json", WHEN).collect()
    )


# What the collector must never keep


def test_excluded_properties_never_reach_the_snapshot(tmp_path: Path) -> None:
    resources = {
        "Helper": agent(
            Description=CANARY,
            Instruction=CANARY,
            PromptOverrideConfiguration={"PromptConfigurations": [{"BasePromptTemplate": CANARY}]},
            AgentCollaborators=[{"CollaboratorName": "x", "CollaborationInstruction": CANARY}],
            ActionGroups=[
                {
                    "ActionGroupName": "act",
                    "Description": CANARY,
                    "ApiSchema": {"Payload": CANARY},
                    "FunctionSchema": {"Functions": [{"Name": "f", "Description": CANARY}]},
                }
            ],
        ),
        "Handler": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Code": {"ZipFile": CANARY},
                "Environment": {"Variables": {"TOKEN": CANARY}},
            },
        },
        "Rail": {
            "Type": "AWS::Bedrock::Guardrail",
            "Properties": {"BlockedInputMessaging": CANARY, "BlockedOutputsMessaging": CANARY},
        },
        "Support": {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": CANARY,
                "Description": CANARY,
                "EnvironmentVariables": {"TOKEN": CANARY},
            },
        },
        "Crm": {
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {"Name": CANARY, "Description": CANARY},
        },
        "Lookup": {
            "Type": "AWS::BedrockAgentCore::GatewayTarget",
            "Properties": {"Name": CANARY, "TargetConfiguration": {"Mcp": {"McpServer": CANARY}}},
        },
    }
    parameters = {"Secret": {"Type": "String", "Default": CANARY}}
    snapshot = collect(tmp_path, resources, Parameters=parameters, Description=CANARY)
    assert CANARY not in snapshot.model_dump_json()


def test_parameters_of_managed_connectors_never_reach_the_snapshot(tmp_path: Path) -> None:
    crawler = managed(
        "WEB",
        connectionConfiguration={
            "seedUrls": [f"https://{CANARY}:{CANARY}@docs.example.com/{CANARY}?key={CANARY}"],
            "authType": "BASIC_AUTH",
            "secretArn": f"arn:aws:secretsmanager:eu-central-1:111122223333:secret:{CANARY}",
            "vpcConfiguration": {"vpcConfigurationId": CANARY},
        },
        crawlConfiguration={"crawlDepth": 3, "syncScope": CANARY},
        filterConfiguration={"inclusionPatterns": [CANARY], "exclusionPatterns": [CANARY]},
    )
    crawler["ManagedKnowledgeBaseConnectorConfiguration"].update(
        DeletionProtectionConfiguration={"DeletionProtectionStatus": CANARY},
        MediaExtractionConfiguration={"ImageExtractionConfiguration": CANARY},
        SyncSchedule={"Weekly": {"DayOfWeek": CANARY}},
    )
    archive = managed(
        "S3",
        connectionConfiguration={"bucketName": "archive", "bucketOwnerAccountId": "444455556666"},
        filterConfiguration={"maxFileSizeInMegaBytes": CANARY},
    )
    resources = {
        "Docs": knowledge_base(),
        "Web": data_source(crawler),
        "Archive": data_source(archive),
    }
    dumped = collect(tmp_path, resources).model_dump_json()
    assert "docs.example.com" in dumped
    assert "store/archive" in dumped
    for value in (CANARY, "111122223333", "444455556666"):
        assert value not in dumped


@pytest.mark.parametrize(
    "properties",
    [
        {"ActionGroups": CANARY},
        {"FoundationModel": [CANARY]},
        {"KnowledgeBases": [CANARY]},
    ],
)
def test_errors_do_not_repeat_values(tmp_path: Path, properties: dict[str, Any]) -> None:
    path = tmp_path / "app.json"
    path.write_text(json.dumps({"Resources": {"Helper": agent(**properties)}}))
    with pytest.raises(CollectionError) as error:
        CloudFormationCollector(path, WHEN).collect()
    assert "Resources.Helper.Properties" in str(error.value)
    assert CANARY not in str(error.value)


@pytest.mark.parametrize(
    ("configuration", "location"),
    [
        (
            {
                "Type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
                "ManagedKnowledgeBaseConnectorConfiguration": {"ConnectorParameters": CANARY},
            },
            "ManagedKnowledgeBaseConnectorConfiguration.ConnectorParameters: must be a mapping",
        ),
        (
            managed("S3", connectionConfiguration={"bucketName": [CANARY]}),
            "connectionConfiguration.bucketName: must be text or a reference",
        ),
    ],
)
def test_errors_in_managed_connectors_do_not_repeat_values(
    tmp_path: Path, configuration: dict[str, Any], location: str
) -> None:
    path = tmp_path / "app.json"
    resources = {"Docs": knowledge_base(), "Feed": data_source(configuration)}
    path.write_text(json.dumps({"Resources": resources}))
    with pytest.raises(CollectionError) as error:
        CloudFormationCollector(path, WHEN).collect()
    assert "Resources.Feed.Properties.DataSourceConfiguration." in str(error.value)
    assert location in str(error.value)
    assert CANARY not in str(error.value)


# Malformed templates


def test_short_forms_of_intrinsic_functions_are_read(tmp_path: Path) -> None:
    content = """
Resources:
  Role: {Type: AWS::IAM::Role}
  Helper:
    Type: AWS::Bedrock::Agent
    Properties:
      AgentName: !Sub "${AWS::StackName}-helper"
      AgentResourceRoleArn: !GetAtt Role.Arn
      FoundationModel: !If [Prod, model-a, model-b]
"""
    path = tmp_path / "app.yaml"
    path.write_text(content)
    snapshot = CloudFormationCollector(path, WHEN).collect()
    assert edges(snapshot, EdgeKind.RUNS_AS) == {("agent/Helper", "identity/Role")}
    assert gap("agent/Helper.models", bedrock.UNRESOLVED) in snapshot.gaps


@pytest.mark.parametrize(
    ("content", "name", "message"),
    [
        ("Resources:\n  A: {Type: x}\n  A: {Type: y}\n", "app.yaml", "duplicate key"),
        ('{"Resources": {"A": {"Type": "x"}, "A": {"Type": "y"}}}', "app.json", "duplicate key"),
        ("x: &a {Type: x}\nResources:\n  A: *a\n", "app.yaml", "aliases are not supported"),
        ("Resources:\n  A: !Unknown x\n", "app.yaml", "could not determine a constructor"),
        ("Description: x\n", "app.yaml", "Resources: is missing"),
        ("- Resources\n", "app.yaml", "template: must be a mapping"),
        ("Resources:\n  A: {Properties: {}}\n", "app.yaml", "Resources.A.Type: must be text"),
        ('{"Resources": ', "app.json", "line 1"),
    ],
)
def test_malformed_templates_are_rejected(
    tmp_path: Path, content: str, name: str, message: str
) -> None:
    assert message in collect_error(tmp_path, content, name)


def test_large_templates_are_rejected(tmp_path: Path) -> None:
    content = "Resources: {}\n" + "#" * MAX_BYTES
    assert "larger than 5 MB" in collect_error(tmp_path, content)


def test_unreadable_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(CollectionError, match="cannot read"):
        CloudFormationCollector(tmp_path / "missing.yaml").collect()


def test_knowledge_base_set_at_deployment_is_a_gap(tmp_path: Path) -> None:
    bases = [{"KnowledgeBaseId": {"Ref": "KbId"}}]
    snapshot = collect(tmp_path, {"Helper": agent(KnowledgeBases=bases)})
    assert gap("agent/Helper.knowledge", bedrock.UNRESOLVED) in snapshot.gaps
    assert edges(snapshot, EdgeKind.RETRIEVES_FROM) == set()


@pytest.mark.parametrize(
    ("signature", "effect"),
    [
        ("ANTHROPIC.Bash", ToolEffect.CODE_EXECUTION),
        ("ANTHROPIC.Computer", ToolEffect.CODE_EXECUTION),
        ("ANTHROPIC.TextEditor", ToolEffect.WRITE),
    ],
)
def test_built_in_action_groups_that_return_control(signature: str, effect: ToolEffect) -> None:
    group = {
        "ActionGroupName": "act",
        "ParentActionGroupSignature": signature,
        "ActionGroupExecutor": {"CustomControl": "RETURN_CONTROL"},
    }
    snapshot = collect_template({"Helper": agent(ActionGroups=[group])})
    built_in = node(snapshot, "tool/Helper/act")
    assert isinstance(built_in, Tool)
    assert built_in.effect is effect
    assert built_in.origin is ToolOrigin.PLATFORM
    assert gap("tool/Helper/act.identity", bedrock.APPLICATION_RUNS_CALLS) in snapshot.gaps


def test_unknown_built_in_action_group_is_a_gap() -> None:
    group = {"ActionGroupName": "act", "ParentActionGroupSignature": "VENDOR.Unknown"}
    snapshot = collect_template({"Helper": agent(ActionGroups=[group])})
    built_in = node(snapshot, "tool/Helper/act")
    assert isinstance(built_in, Tool)
    assert built_in.effect is None
    assert built_in.origin is ToolOrigin.PLATFORM
    assert gap("tool/Helper/act.effect", bedrock.UNKNOWN_SIGNATURE) in snapshot.gaps


# IAM policies of roles (docs/specs/iam-policies.md)

BUCKET = {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "contract-documents"}}
INDEX_ARN = {"Fn::GetAtt": ["Index", "KnowledgeBaseArn"]}
SUB_INDEX_ARN = {
    "Fn::Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}:${AWS::AccountId}"
    ":knowledge-base/${Index}"
}
SUB_MODEL_ARN = {
    "Fn::Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}::foundation-model/vendor.model-v1"
}
BUCKET_ARN = {"Fn::GetAtt": ["Bucket", "Arn"]}


def role_resource(*policies: dict[str, Any], **properties: Any) -> dict[str, Any]:
    """A role with named inline policies, the way a template states them."""
    inline = [
        {
            "PolicyName": f"policy-{index}",
            "PolicyDocument": {"Version": "2012-10-17", "Statement": [s]},
        }
        for index, statement in enumerate(policies)
        for s in [statement]
    ]
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {"RoleName": "agent-role", "Policies": inline, **properties},
    }


def allow(actions: Any, resources: Any, **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **more}


def agent_template(role: dict[str, Any], **more: dict[str, Any]) -> Snapshot:
    resources: dict[str, Any] = {
        "Bucket": BUCKET,
        "Index": {"Type": "AWS::Bedrock::KnowledgeBase", "Properties": {"Name": "contracts"}},
        "Docs": {
            "Type": "AWS::Bedrock::DataSource",
            "Properties": {
                "Name": "docs",
                "KnowledgeBaseId": {"Fn::GetAtt": ["Index", "KnowledgeBaseId"]},
                "DataSourceConfiguration": {
                    "Type": "S3",
                    "S3Configuration": {"BucketArn": BUCKET_ARN},
                },
            },
        },
        "AgentRole": role,
        "Helper": agent(
            FoundationModel="vendor.model-v1",
            AgentResourceRoleArn={"Fn::GetAtt": ["AgentRole", "Arn"]},
        ),
        **more,
    }
    return collect_template(resources)


def access_of(snapshot: Snapshot) -> dict[str, Any]:
    return {
        edge.target: edge.access for edge in snapshot.edges if edge.kind is EdgeKind.HAS_ROLE_ON
    }


def role_gap(snapshot: Snapshot) -> str | None:
    return next((g.reason for g in snapshot.gaps if g.scope == "identity/AgentRole.roles"), None)


def test_inline_policy_with_template_references_gives_access() -> None:
    """Spec 6: GetAtt, Sub and pseudo parameters resolve to the resources of the template."""
    snapshot = agent_template(
        role_resource(
            allow("bedrock:Retrieve", INDEX_ARN),
            allow("bedrock:InvokeModel", SUB_MODEL_ARN),
            allow(["s3:GetObject", "s3:ListBucket"], [BUCKET_ARN, {"Fn::Sub": "${Bucket.Arn}/*"}]),
        )
    )
    assert access_of(snapshot) == {
        "index/Index": AccessLevel.READ,
        "model/Helper": AccessLevel.READ,
        "store/Bucket": AccessLevel.READ,
    }
    # Only the bucket policy that no template line shows is open.
    assert role_gap(snapshot) == "a bucket policy can grant more and is not read"


def test_sub_with_pseudo_parameters_names_the_knowledge_base() -> None:
    snapshot = agent_template(role_resource(allow("bedrock:Retrieve", SUB_INDEX_ARN)))
    assert access_of(snapshot)["index/Index"] is AccessLevel.READ


def test_join_resolves_a_resource() -> None:
    joined = {"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ":s3:::", {"Ref": "Bucket"}]]}
    snapshot = agent_template(role_resource(allow("s3:ListBucket", joined)))
    assert access_of(snapshot) == {"store/Bucket": AccessLevel.READ}


def managed_documents(bucket: Any) -> dict[str, Any]:
    return {
        "Type": "AWS::Bedrock::DataSource",
        "Properties": {
            "Name": "docs",
            "KnowledgeBaseId": {"Fn::GetAtt": ["Index", "KnowledgeBaseId"]},
            "DataSourceConfiguration": managed(
                "S3", connectionConfiguration={"bucketName": bucket}
            ),
        },
    }


def test_managed_s3_connector_names_a_bucket_of_the_template_by_reference() -> None:
    snapshot = agent_template(
        role_resource(allow("s3:GetObject", {"Fn::Sub": "${Bucket.Arn}/*"})),
        Docs=managed_documents({"Ref": "Bucket"}),
    )
    assert access_of(snapshot) == {"store/Bucket": AccessLevel.READ}


@pytest.mark.parametrize(
    ("resource", "access"),
    [
        ({"Fn::Sub": "arn:${AWS::Partition}:s3:::shared-documents/*"}, AccessLevel.READ),
        # The template leaves the partition open, so a literal one may name another bucket.
        ("arn:aws:s3:::shared-documents/*", None),
    ],
)
def test_managed_s3_connector_names_a_bucket_outside_the_template_by_name(
    resource: Any, access: AccessLevel | None
) -> None:
    snapshot = agent_template(
        role_resource(allow("s3:GetObject", resource)),
        Docs=managed_documents("shared-documents"),
    )
    assert access_of(snapshot) == {"store/shared-documents": access}


def test_managed_policy_by_arn_is_a_reason_and_inline_access_stays() -> None:
    snapshot = agent_template(
        role_resource(
            allow("bedrock:Retrieve", INDEX_ARN),
            ManagedPolicyArns=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )
    )
    assert access_of(snapshot) == {"index/Index": AccessLevel.READ}
    assert "a managed policy is not part of the template" in (role_gap(snapshot) or "")


def test_managed_policy_of_the_template_is_read() -> None:
    managed_policy = {
        "Type": "AWS::IAM::ManagedPolicy",
        "Properties": {
            "PolicyDocument": {"Statement": [allow("bedrock:*", INDEX_ARN)]},
            "Roles": [{"Ref": "AgentRole"}],
        },
    }
    snapshot = agent_template(role_resource(), Managed=managed_policy)
    assert access_of(snapshot) == {"index/Index": AccessLevel.ADMIN}


def test_managed_policy_named_by_the_role_with_a_reference_is_read() -> None:
    """Source: spec 6; a Ref in ManagedPolicyArns to a policy of the template reads that policy."""
    managed_policy = {
        "Type": "AWS::IAM::ManagedPolicy",
        "Properties": {"PolicyDocument": {"Statement": [allow("bedrock:*", INDEX_ARN)]}},
    }
    role = role_resource(ManagedPolicyArns=[{"Ref": "Managed"}])
    snapshot = agent_template(role, Managed=managed_policy)
    assert access_of(snapshot) == {"index/Index": AccessLevel.ADMIN}
    assert "not part of the template" not in (role_gap(snapshot) or "")


def test_policy_resource_attached_through_roles_is_read() -> None:
    policy = {
        "Type": "AWS::IAM::Policy",
        "Properties": {
            "PolicyName": "extra",
            "PolicyDocument": {
                "Statement": [allow("s3:PutObject", {"Fn::Sub": "${Bucket.Arn}/*"})]
            },
            "Roles": [{"Ref": "AgentRole"}],
        },
    }
    snapshot = agent_template(role_resource(), Extra=policy)
    assert access_of(snapshot) == {"store/Bucket": AccessLevel.WRITE}


def test_value_set_at_deployment_is_possible_for_every_resource() -> None:
    """Spec 4: an unresolved resource may be anything, so no level is certain."""
    snapshot = agent_template(role_resource(allow("bedrock:Retrieve", {"Ref": "Parameter"})))
    assert access_of(snapshot) == {"index/Index": None}
    assert "only known at deployment" in (role_gap(snapshot) or "")


def test_statement_chosen_by_a_condition_function_is_open() -> None:
    document = {"Fn::If": ["Prod", allow("s3:*", "*"), {"Ref": "AWS::NoValue"}]}
    role = role_resource(allow("bedrock:Retrieve", INDEX_ARN))
    role["Properties"]["Policies"].append(
        {"PolicyName": "chosen", "PolicyDocument": {"Statement": [document]}}
    )
    snapshot = agent_template(role)
    assert set(access_of(snapshot)) >= {"index/Index"}
    assert all(level is None for level in access_of(snapshot).values())


def test_policies_set_by_a_function_are_open() -> None:
    snapshot = agent_template(role_resource(Policies={"Fn::If": ["A", [], []]}))
    assert "only known at deployment" in (role_gap(snapshot) or "")


def test_permissions_boundary_gives_no_access() -> None:
    snapshot = agent_template(
        role_resource(
            allow("bedrock:Retrieve", INDEX_ARN),
            PermissionsBoundary="arn:aws:iam::123456789012:policy/boundary",
        )
    )
    assert access_of(snapshot) == {}
    assert role_gap(snapshot) == "a permissions boundary is set"
    assert "123456789012" not in snapshot.model_dump_json()


def test_administrator_policy_is_admin_on_everything_in_the_snapshot() -> None:
    snapshot = agent_template(role_resource(allow("*", "*")))
    assert set(access_of(snapshot).values()) == {AccessLevel.ADMIN}
    assert set(access_of(snapshot)) == {"index/Index", "model/Helper", "store/Bucket"}


def test_literal_arn_in_a_template_is_possible_only() -> None:
    """Spec 2: a literal region and account where the template leaves them open."""
    literal = "arn:aws:bedrock:eu-central-1:123456789012:knowledge-base/*"
    snapshot = agent_template(role_resource(allow("bedrock:Retrieve", literal)))
    assert access_of(snapshot) == {"index/Index": None}


def test_role_without_policies_has_no_access() -> None:
    snapshot = agent_template(role_resource())
    assert access_of(snapshot) == {}


def test_policy_text_never_reaches_the_snapshot() -> None:
    """Source: policies are read and dropped. Canaries sit in a Sid, a name, a resource, a tag."""
    statement = {
        "Sid": CANARY,
        "Effect": "Allow",
        "Action": "bedrock:Retrieve",
        "Resource": [INDEX_ARN, f"arn:aws:s3:::{CANARY}/*"],
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": CANARY}},
    }
    role = role_resource(statement)
    role["Properties"]["Policies"][0]["PolicyName"] = CANARY
    assert CANARY not in agent_template(role).model_dump_json()


# Review of the IAM reading: policies that the reader cannot link to a role, and shared models


def policy_resource(kind: str, statement: dict[str, Any], **properties: Any) -> dict[str, Any]:
    return {
        "Type": kind,
        "Properties": {
            "PolicyName": "extra",
            "PolicyDocument": {"Statement": [statement]},
            **properties,
        },
    }


def test_role_policy_resource_is_read_by_the_name_of_its_role() -> None:
    """Source: review of the IAM reading; AWS::IAM::RolePolicy attaches by RoleName."""
    attached = policy_resource(
        "AWS::IAM::RolePolicy", allow("bedrock:Retrieve", INDEX_ARN), RoleName={"Ref": "AgentRole"}
    )
    snapshot = agent_template(role_resource(), Extra=attached)
    assert access_of(snapshot) == {"index/Index": AccessLevel.READ}


def test_policy_resource_names_its_role_by_the_literal_name() -> None:
    attached = policy_resource(
        "AWS::IAM::Policy", allow("bedrock:Retrieve", INDEX_ARN), Roles=["agent-role"]
    )
    snapshot = agent_template(role_resource(), Extra=attached)
    assert access_of(snapshot) == {"index/Index": AccessLevel.READ}


@pytest.mark.parametrize(
    "attachment",
    [
        {"Roles": [{"Ref": "RoleParameter"}]},
        {"Roles": {"Fn::Split": [",", {"Ref": "RoleParameter"}]}},
        {"Roles": [{"Fn::GetAtt": cast(list[str], [])}]},
    ],
)
def test_policy_that_may_belong_to_any_role_leaves_every_role_open(
    attachment: dict[str, Any],
) -> None:
    """Source: AGENTS.md, missing data gives unknown. A policy of unclear owner never passes."""
    unclear = policy_resource("AWS::IAM::Policy", allow("bedrock:*", INDEX_ARN), **attachment)
    snapshot = agent_template(role_resource(allow("bedrock:Retrieve", INDEX_ARN)), Extra=unclear)
    assert "only known at deployment" in (role_gap(snapshot) or "")


def test_role_policy_without_a_role_name_leaves_every_role_open() -> None:
    unclear = policy_resource("AWS::IAM::RolePolicy", allow("bedrock:*", INDEX_ARN))
    snapshot = agent_template(role_resource(), Extra=unclear)
    assert "only known at deployment" in (role_gap(snapshot) or "")


def test_policy_of_a_role_outside_the_template_changes_nothing() -> None:
    other = policy_resource(
        "AWS::IAM::Policy", allow("bedrock:*", INDEX_ARN), Roles=["some-other-role"]
    )
    snapshot = agent_template(role_resource(allow("bedrock:Retrieve", INDEX_ARN)), Extra=other)
    assert access_of(snapshot) == {"index/Index": AccessLevel.READ}
    assert "deployment" not in (role_gap(snapshot) or "")


def test_literal_name_equal_to_a_logical_id_names_no_role_of_the_template() -> None:
    """Source: AGENTS.md, missing data gives unknown. A role without RoleName has no literal one."""
    other = policy_resource(
        "AWS::IAM::Policy",
        {"Effect": "Deny", "Action": "bedrock:*", "Resource": INDEX_ARN},
        Roles=["AgentRole"],
    )
    role = role_resource(allow("bedrock:*", INDEX_ARN), RoleName=None)
    snapshot = agent_template(role, Other=other)
    assert access_of(snapshot) == {"index/Index": AccessLevel.ADMIN}


def test_literal_name_may_be_the_name_that_a_function_gives_a_role() -> None:
    other = policy_resource(
        "AWS::IAM::Policy", allow("bedrock:*", INDEX_ARN), Roles=["app-eu-central-1"]
    )
    role = role_resource(
        allow("bedrock:Retrieve", INDEX_ARN), RoleName={"Fn::Sub": "app-${AWS::Region}"}
    )
    snapshot = agent_template(role, Other=other)
    assert "only known at deployment" in (role_gap(snapshot) or "")


@pytest.mark.parametrize("effect", [["Allow"], {"Allow": 1, "Deny": 2}, 7])
def test_malformed_effect_is_an_unreadable_document_not_a_crash(effect: Any) -> None:
    """Source: review of the IAM reading; a template that collected before must still collect."""
    statement = {"Effect": effect, "Action": "bedrock:*", "Resource": INDEX_ARN}
    snapshot = agent_template(role_resource(statement))
    assert access_of(snapshot) == {}
    assert "a policy document could not be read" in (role_gap(snapshot) or "")


def two_agents(first_model: Any = "vendor.model-v1", second_model: Any = "vendor.model-v1") -> Any:
    def invoke(name: str) -> dict[str, Any]:
        statement = allow("bedrock:InvokeModel", SUB_MODEL_ARN)
        role = role_resource(statement, RoleName=name)
        return role

    return collect_template(
        {
            "RoleA": invoke("role-a"),
            "RoleB": invoke("role-b"),
            "First": agent(
                FoundationModel=first_model,
                AgentResourceRoleArn={"Fn::GetAtt": ["RoleA", "Arn"]},
            ),
            "Second": agent(
                FoundationModel=second_model,
                AgentResourceRoleArn={"Fn::GetAtt": ["RoleB", "Arn"]},
            ),
        }
    )


def test_agents_of_one_model_each_reach_only_their_own_model_node() -> None:
    """Source: review of the IAM reading; one ARN names the model nodes of both agents."""
    snapshot = two_agents()
    reached = {
        (edge.source, edge.target) for edge in snapshot.edges if edge.kind is EdgeKind.HAS_ROLE_ON
    }
    assert reached == {("identity/RoleA", "model/First"), ("identity/RoleB", "model/Second")}


def test_role_of_an_agent_whose_model_is_set_at_deployment_is_open() -> None:
    """Source: AGENTS.md, missing data gives unknown. The access to that model is not evaluated."""
    snapshot = two_agents(second_model={"Ref": "ModelParameter"})
    gaps = {g.scope: g.reason for g in snapshot.gaps}
    assert "could not be evaluated" in gaps["identity/RoleB.roles"]
    assert "could not be evaluated" not in gaps.get("identity/RoleA.roles", "")


def test_knowledge_base_outside_the_template_makes_the_role_open() -> None:
    external = agent(
        KnowledgeBases=[{"KnowledgeBaseId": "EXTERNALKB1"}],
        FoundationModel="vendor.model-v1",
        AgentResourceRoleArn={"Fn::GetAtt": ["AgentRole", "Arn"]},
    )
    snapshot = collect_template(
        {"AgentRole": role_resource(allow("bedrock:*", "*")), "Helper": external}
    )
    assert "could not be evaluated" in (role_gap(snapshot) or "")


# Lambda functions: the target of a function is each tool that it runs

HANDLER_ARN = {"Fn::GetAtt": ["Handler", "Arn"]}


def handler(**properties: Any) -> dict[str, Any]:
    role = {"Fn::GetAtt": ["ToolRole", "Arn"]}
    return {"Type": "AWS::Lambda::Function", "Properties": {"Role": role, **properties}}


def tool_template(
    agent_role: dict[str, Any],
    tool_role: dict[str, Any] | None = None,
    executor: Any = HANDLER_ARN,
    **more: dict[str, Any],
) -> Snapshot:
    """One agent with one action group that the function Handler runs as ToolRole."""
    group = {"ActionGroupName": "act", "ActionGroupExecutor": {"Lambda": executor}}
    resources: dict[str, Any] = {
        "AgentRole": agent_role,
        "ToolRole": tool_role or role_resource(RoleName="tool-role"),
        "Handler": handler(),
        "Helper": agent(
            FoundationModel="vendor.model-v1",
            AgentResourceRoleArn={"Fn::GetAtt": ["AgentRole", "Arn"]},
            ActionGroups=[group],
        ),
        **more,
    }
    return collect_template(resources)


def roles_on(snapshot: Snapshot) -> dict[tuple[str, str], AccessLevel | None]:
    return {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }


@pytest.mark.parametrize(
    "resource",
    [
        HANDLER_ARN,
        {"Fn::Sub": "${Handler.Arn}:live"},
        {
            "Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}"
            ":function:${Handler}"
        },
    ],
)
def test_invoking_the_function_of_a_tool_is_read_on_the_tool(resource: Any) -> None:
    """Spec 2: GetAtt Arn, a qualified Sub and Ref (the function name) name the tool's function."""
    snapshot = tool_template(role_resource(allow("lambda:InvokeFunction", resource)))
    assert roles_on(snapshot)[("identity/AgentRole", "tool/Helper/act")] is AccessLevel.READ
    # The template holds the whole policy of its function, and it grants no role.
    assert role_gap(snapshot) is None


def test_changing_its_own_function_is_write_for_the_role_that_runs_it() -> None:
    tool_role = role_resource(
        allow(["lambda:GetFunction", "lambda:UpdateFunctionCode"], HANDLER_ARN), RoleName="tool"
    )
    snapshot = tool_template(role_resource(), tool_role)
    assert roles_on(snapshot) == {("identity/ToolRole", "tool/Helper/act"): AccessLevel.WRITE}


def test_function_name_of_the_template_names_the_function() -> None:
    named = "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:contract-lookup"
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", {"Fn::Sub": named})),
        Handler=handler(FunctionName="contract-lookup"),
    )
    assert roles_on(snapshot)[("identity/AgentRole", "tool/Helper/act")] is AccessLevel.READ


def test_literal_function_arn_in_a_template_is_possible_only() -> None:
    """Spec 2: a literal region and account where the template leaves them open."""
    literal = "arn:aws:lambda:eu-central-1:123456789012:function:contract-lookup"
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", literal)),
        Handler=handler(FunctionName="contract-lookup"),
    )
    assert roles_on(snapshot)[("identity/AgentRole", "tool/Helper/act")] is None
    assert Reason.ENVIRONMENT.value in (role_gap(snapshot) or "")


def test_function_outside_the_template_is_named_by_its_arn() -> None:
    other = "arn:aws:lambda:eu-west-1:123456789012:function:other"
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", f"{other}:*")), executor=other
    )
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): AccessLevel.READ}


def test_tool_whose_function_is_unresolved_leaves_its_caller_open() -> None:
    """Source: AGENTS.md, missing data gives unknown. The function of the tool is not known."""
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", "*")),
        executor={"Fn::ImportValue": "Handler"},
    )
    assert roles_on(snapshot) == {}
    assert Reason.UNTARGETED.value in (role_gap(snapshot) or "")


def test_wildcard_over_all_functions_reaches_beyond_the_snapshot() -> None:
    snapshot = tool_template(role_resource(allow("lambda:*", "*")))
    assert roles_on(snapshot)[("identity/AgentRole", "tool/Helper/act")] is AccessLevel.ADMIN
    assert Reason.BEYOND.value in (role_gap(snapshot) or "")


def test_policy_on_one_function_reaches_no_other_function_of_the_template() -> None:
    """Source: the open partition, region and account of a template must not hide the names."""
    group = {
        "ActionGroupName": "act",
        "ActionGroupExecutor": {"Lambda": {"Fn::GetAtt": ["Other", "Arn"]}},
    }
    second = agent(
        AgentName="second",
        FoundationModel="vendor.model-v1",
        AgentResourceRoleArn={"Fn::GetAtt": ["SecondRole", "Arn"]},
        ActionGroups=[group],
    )
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", HANDLER_ARN)),
        Other=handler(),
        SecondRole=role_resource(RoleName="second"),
        Second=second,
    )
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): AccessLevel.READ}


def shared_function(third: dict[str, Any] | None = None) -> Snapshot:
    """Two agents whose action groups the one function Handler runs."""

    def helper(name: str, role: str) -> dict[str, Any]:
        group = {"ActionGroupName": "act", "ActionGroupExecutor": {"Lambda": HANDLER_ARN}}
        return agent(
            AgentName=name,
            FoundationModel="vendor.model-v1",
            AgentResourceRoleArn={"Fn::GetAtt": [role, "Arn"]},
            ActionGroups=[group],
        )

    invoke = allow("lambda:InvokeFunction", HANDLER_ARN)
    resources: dict[str, Any] = {
        "RoleA": role_resource(invoke, RoleName="role-a"),
        "RoleB": role_resource(invoke, RoleName="role-b"),
        "ToolRole": role_resource(allow("lambda:GetFunction", HANDLER_ARN), RoleName="tool"),
        "Handler": handler(),
        "First": helper("first", "RoleA"),
        "Second": helper("second", "RoleB"),
        **(third or {}),
    }
    return collect_template(resources)


def test_agents_that_share_a_function_each_reach_only_their_own_tool() -> None:
    """Source: one ARN names the function of both tools, as one ARN names a shared model."""
    snapshot = shared_function()
    assert roles_on(snapshot) == {
        ("identity/RoleA", "tool/First/act"): AccessLevel.READ,
        ("identity/RoleB", "tool/Second/act"): AccessLevel.READ,
        # The function runs both tools as its role, so its role uses both.
        ("identity/ToolRole", "tool/First/act"): AccessLevel.READ,
        ("identity/ToolRole", "tool/Second/act"): AccessLevel.READ,
    }


def test_role_that_uses_none_of_the_tools_of_a_function_reaches_all_of_them() -> None:
    other = agent(
        AgentName="other",
        FoundationModel="vendor.model-v1",
        AgentResourceRoleArn={"Fn::GetAtt": ["RoleC", "Arn"]},
    )
    role = role_resource(allow("lambda:InvokeFunction", HANDLER_ARN), RoleName="role-c")
    snapshot = shared_function({"RoleC": role, "Other": other})
    reached = {target for source, target in roles_on(snapshot) if source == "identity/RoleC"}
    assert reached == {"tool/First/act", "tool/Second/act"}


def test_function_name_never_reaches_the_snapshot() -> None:
    """Source: a FunctionName is read only to match policies and is then dropped."""
    resource = f"arn:aws:lambda:eu-central-1:123456789012:function:{CANARY}"
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", resource)),
        Handler=handler(FunctionName=CANARY),
    )
    assert CANARY not in snapshot.model_dump_json()


# Function policies: the permissions of a template are the whole policy of each function that it
# defines (docs/specs/iam-policies.md, section 9). Source: the goal of reading the resource
# policies of Lambda functions, so a role that reaches the function of a tool can be decided.

AGENT_ROLE_ARN = {"Fn::GetAtt": ["AgentRole", "Arn"]}


def invokes() -> dict[str, Any]:
    return role_resource(allow("lambda:InvokeFunction", HANDLER_ARN))


def permission(principal: Any, function: Any = HANDLER_ARN, **more: Any) -> dict[str, Any]:
    properties = {"FunctionName": function, "Action": "lambda:InvokeFunction", **more}
    return {"Type": "AWS::Lambda::Permission", "Properties": {**properties, "Principal": principal}}


@pytest.mark.parametrize(
    "allowed",
    [
        permission("bedrock.amazonaws.com", SourceArn={"Fn::GetAtt": ["Helper", "AgentArn"]}),
        permission({"Ref": "AWS::AccountId"}),
        permission("123456789012"),
        permission({"Fn::GetAtt": ["ToolRole", "Arn"]}),
    ],
)
def test_permission_for_another_principal_leaves_the_role_decided(allowed: dict[str, Any]) -> None:
    snapshot = tool_template(invokes(), Allowed=allowed)
    assert roles_on(snapshot)[("identity/AgentRole", "tool/Helper/act")] is AccessLevel.READ
    assert role_gap(snapshot) is None


@pytest.mark.parametrize(
    "function",
    [
        HANDLER_ARN,
        {"Ref": "Handler"},
        "contract-lookup",
        "contract-lookup:live",
    ],
)
def test_permission_for_the_role_is_its_access_to_the_tool(function: Any) -> None:
    """A grant to the role's ARN needs no identity policy within one account."""
    snapshot = tool_template(
        role_resource(),
        Handler=handler(FunctionName="contract-lookup"),
        Allowed=permission(AGENT_ROLE_ARN, function),
    )
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): AccessLevel.READ}
    assert role_gap(snapshot) is None


def test_permission_on_a_literal_account_is_possible_only() -> None:
    """The template leaves its account open, so the literal one may be another account."""
    snapshot = tool_template(
        role_resource(),
        Handler=handler(FunctionName="contract-lookup"),
        Allowed=permission(AGENT_ROLE_ARN, "123456789012:function:contract-lookup"),
    )
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): None}
    assert role_gap(snapshot) == Reason.ENVIRONMENT.value


def test_permission_for_the_role_with_a_source_condition_is_possible_only() -> None:
    source = {"Fn::GetAtt": ["Helper", "AgentArn"]}
    snapshot = tool_template(role_resource(), Allowed=permission(AGENT_ROLE_ARN, SourceArn=source))
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): None}


def test_permission_for_every_principal_is_a_reason_and_no_access() -> None:
    snapshot = tool_template(role_resource(), Allowed=permission("*"))
    assert roles_on(snapshot) == {}
    assert role_gap(snapshot) == Reason.EVERYONE.value


def test_permission_for_a_literal_role_arn_may_be_for_the_role() -> None:
    """The template leaves its account open, so a literal account may be the one it deploys to."""
    literal = "arn:aws:iam::123456789012:role/agent-role"
    snapshot = tool_template(role_resource(), Allowed=permission(literal))
    assert roles_on(snapshot) == {}
    assert role_gap(snapshot) == Reason.PRINCIPAL.value


@pytest.mark.parametrize(
    "allowed",
    [
        permission(AGENT_ROLE_ARN, {"Ref": "FunctionParameter"}),
        permission({"Ref": "CallerParameter"}),
    ],
)
def test_permission_set_at_deployment_leaves_the_role_open(allowed: dict[str, Any]) -> None:
    """Source: AGENTS.md, missing data gives unknown. It may be for the role and the function."""
    snapshot = tool_template(invokes(), Allowed=allowed)
    assert role_gap(snapshot) == Reason.UNRESOLVED.value


def test_function_outside_the_template_keeps_its_policy_unread() -> None:
    """Source: AGENTS.md, missing data gives unknown. Its other permissions are elsewhere."""
    other = "arn:aws:lambda:eu-west-1:123456789012:function:other"
    snapshot = tool_template(
        role_resource(allow("lambda:InvokeFunction", other)),
        executor=other,
        Allowed=permission("bedrock.amazonaws.com", other),
    )
    assert roles_on(snapshot) == {("identity/AgentRole", "tool/Helper/act"): AccessLevel.READ}
    assert role_gap(snapshot) == Reason.FUNCTION_POLICY.value


def test_permission_values_never_reach_the_snapshot() -> None:
    """Source: AGENTS.md, never collect secrets. A permission is read and then dropped."""
    allowed = permission(
        f"arn:aws:iam::123456789012:role/{CANARY}",
        SourceArn=f"arn:aws:bedrock:eu-central-1:123456789012:agent/{CANARY}",
        SourceAccount=CANARY,
        EventSourceToken=CANARY,
        PrincipalOrgID=CANARY,
    )
    snapshot = tool_template(invokes(), Allowed=allowed, Other=permission("*", CANARY))
    assert CANARY not in snapshot.model_dump_json()


# GuardDuty and model invocation logging
#
# docs/specs/deployment-settings-collectors.md, section 4: a GuardDuty detector in the template sets
# threat_protection of every agent's model, and request_logging stays unknown.


def detector(ai_protection: Any = "ENABLED", **properties: Any) -> dict[str, Any]:
    """A detector as AWS documents it, with the AI_PROTECTION entry left out when None."""
    features: list[Any] = [{"Name": "RUNTIME_MONITORING", "Status": "ENABLED"}]
    if ai_protection is not None:
        features.append({"Name": "AI_PROTECTION", "Status": ai_protection})
    return {
        "Type": "AWS::GuardDuty::Detector",
        "Properties": {"Enable": True, "Features": features, **properties},
    }


def threat_protection(tmp_path: Path, **resources: Any) -> tuple[bool | None, str | None]:
    snapshot = collect(tmp_path, {"Helper": agent(), **resources})
    model = node(snapshot, "model/Helper")
    assert isinstance(model, ModelDeployment)
    reasons = {item.scope: item.reason for item in snapshot.gaps}
    assert reasons["model/Helper.request_logging"] == NO_INVOCATION_LOGGING
    return model.threat_protection, reasons.get("model/Helper.threat_protection")


@pytest.mark.parametrize(
    ("resources", "expected"),
    [
        pytest.param({"Watch": detector()}, True, id="AI Protection on"),
        pytest.param({"Watch": detector("DISABLED")}, False, id="AI Protection off"),
        pytest.param({"Watch": detector(Enable=False)}, False, id="detector off"),
    ],
)
def test_a_detector_in_the_template_sets_threat_protection_of_the_agent_model(
    tmp_path: Path, resources: dict[str, Any], expected: bool
) -> None:
    assert threat_protection(tmp_path, **resources) == (expected, None)


@pytest.mark.parametrize(
    ("resources", "reason"),
    [
        pytest.param({}, NO_DETECTOR, id="no detector"),
        pytest.param({"Watch": detector(None)}, NO_AI_PROTECTION, id="AI Protection not stated"),
        pytest.param(
            {"Watch": detector(), "Second": detector()}, SEVERAL_DETECTORS, id="two detectors"
        ),
        pytest.param(
            {"Watch": {**detector(), "Condition": "InProduction"}},
            bedrock.UNRESOLVED,
            id="condition",
        ),
        pytest.param(
            {"Watch": detector(Enable={"Ref": "GuardDutyOn"})},
            bedrock.UNRESOLVED,
            id="Enable set at deployment",
        ),
        pytest.param(
            {"Watch": detector({"Fn::If": ["InProduction", "ENABLED", "DISABLED"]})},
            bedrock.UNRESOLVED,
            id="status set at deployment",
        ),
        pytest.param(
            {"Watch": detector(Features="AI_PROTECTION")}, DETECTOR_ODD, id="features not a list"
        ),
        pytest.param(
            {"Watch": {"Type": "AWS::GuardDuty::Detector", "Properties": [CANARY]}},
            DETECTOR_ODD,
            id="properties not a map",
        ),
    ],
)
def test_a_detector_that_does_not_say_leaves_threat_protection_unknown_with_its_reason(
    tmp_path: Path, resources: dict[str, Any], reason: str
) -> None:
    assert threat_protection(tmp_path, **resources) == (None, reason)
