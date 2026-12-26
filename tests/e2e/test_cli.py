import builtins
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from wardscape.cli import app
from wardscape.model.snapshot import Snapshot

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
runner = CliRunner()


def write(path: Path, data: dict[str, Any]) -> str:
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize(
    ("name", "options", "exit_code"),
    [
        ("vulnerable.json", [], 0),
        ("wardscape.yaml", ["--fail-on", "critical"], 1),
        ("vulnerable.json", ["--fail-on", "high"], 1),
        ("vulnerable.json", ["--fail-on", "critical"], 1),
        ("hardened.json", ["--fail-on", "low", "--fail-on-unknown"], 0),
    ],
)
def test_scan_exit_code(name: str, options: list[str], exit_code: int) -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES / name), *options])
    assert result.exit_code == exit_code, result.output


def test_unknown_only_fails_when_requested(tmp_path: Path, hardened: dict[str, Any]) -> None:
    for edge in hardened["edges"]:
        edge.pop("approval", None)
    path = write(tmp_path / "snapshot.json", hardened)
    assert runner.invoke(app, ["scan", path, "--fail-on", "low"]).exit_code == 0
    assert runner.invoke(app, ["scan", path, "--fail-on-unknown"]).exit_code == 1


@pytest.mark.parametrize("content", [None, "not json", "{}"])
def test_unreadable_snapshot_exits_with_2(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "snapshot.json"
    if content is not None:
        path.write_text(content)
    result = runner.invoke(app, ["scan", str(path)])
    assert result.exit_code == 2
    assert "error:" in result.stderr
    assert result.stdout == ""


def test_output_escapes_control_characters(tmp_path: Path, vulnerable: dict[str, Any]) -> None:
    for node in vulnerable["nodes"]:
        node["name"] = "\x1b[2Jcleared\r\nFAKE \u202e"
    path = write(tmp_path / "snapshot.json", vulnerable)
    for output_format in ("text", "json", "sarif", "html"):
        output = runner.invoke(app, ["scan", path, "-f", output_format]).stdout
        assert "cleared" in output
        assert not {"\x1b", "\r", "\u202e"} & set(output)
        assert "\nFAKE" not in output


def test_empty_result_is_not_presented_as_safe(tmp_path: Path, hardened: dict[str, Any]) -> None:
    hardened["nodes"], hardened["edges"] = [], []
    result = runner.invoke(app, ["scan", write(tmp_path / "snapshot.json", hardened)])
    assert "not evidence of safety" in result.stdout


def test_diff_exit_codes() -> None:
    vulnerable, hardened = (str(EXAMPLES / f"{name}.json") for name in ("vulnerable", "hardened"))
    fixed = runner.invoke(app, ["diff", vulnerable, hardened, "--fail-on", "low"])
    assert fixed.exit_code == 0
    assert "Resolved: 19" in fixed.stdout
    assert runner.invoke(app, ["diff", hardened, vulnerable, "--fail-on", "low"]).exit_code == 1
    assert runner.invoke(app, ["diff", vulnerable, "missing.json"]).exit_code == 2


def test_manifest_with_a_relationship_left_out_is_incomplete(tmp_path: Path) -> None:
    path = tmp_path / "wardscape.yaml"
    path.write_text("version: 1\nlast_reviewed: 2026-01-01\nagents:\n  helper:\n    tools: []\n")
    result = runner.invoke(app, ["scan", str(path)])
    assert result.exit_code == 0
    assert "GAP" in result.stdout
    assert runner.invoke(app, ["scan", str(path), "--fail-on-unknown"]).exit_code == 1


def test_collected_template_can_be_scanned(tmp_path: Path) -> None:
    template = EXAMPLES.parent / "bedrock-assistant" / "template.yaml"
    snapshot = tmp_path / "snapshot.json"
    collected = runner.invoke(
        app, ["collect", "cloudformation", str(template), "-o", str(snapshot)]
    )
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["scan", str(snapshot), "-f", "json", "--fail-on-unknown"])
    assert result.exit_code == 1
    findings = {
        (finding["rule_id"], finding["resource_id"]): finding["status"]
        for finding in json.loads(result.stdout)["findings"]
    }
    assert findings[("untrusted_content_not_separated", "index/ContractsIndex")] == "unknown"
    assert findings[("model_without_prompt_attack_filter", "model/ReportAssistant")] == "fail"
    assert findings[("model_without_prompt_attack_filter", "model/CreditAssistant")] == "pass"


def test_template_with_only_agentcore_resources_is_incomplete_not_empty(tmp_path: Path) -> None:
    template = tmp_path / "agentcore.yaml"
    template.write_text(
        "Resources:\n"
        "  Support: {Type: AWS::BedrockAgentCore::Runtime}\n"
        "  Crm: {Type: AWS::BedrockAgentCore::Gateway}\n"
        "  Lookup:\n"
        "    Type: AWS::BedrockAgentCore::GatewayTarget\n"
        "    Properties: {GatewayIdentifier: !Ref Crm}\n"
    )
    snapshot = tmp_path / "snapshot.json"
    collected = runner.invoke(
        app, ["collect", "cloudformation", str(template), "-o", str(snapshot)]
    )
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["scan", str(snapshot)])
    assert result.exit_code == 0
    for scope in ("agent/Support", "gateway/Crm", "tool/Lookup"):
        assert f"GAP      {scope}: AgentCore resources in a template are not read" in result.stdout
    assert "Collection gaps: 3" in result.stdout
    assert runner.invoke(app, ["scan", str(snapshot), "--fail-on-unknown"]).exit_code == 1


@pytest.mark.parametrize("content", [None, "Resources: [", "Description: x"])
def test_unreadable_template_exits_with_2(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "template.yaml"
    if content is not None:
        path.write_text(content)
    result = runner.invoke(app, ["collect", "cloudformation", str(path)])
    assert result.exit_code == 2
    assert "error:" in result.stderr
    assert result.stdout == ""


def test_manifest_supplements_a_collected_template(tmp_path: Path) -> None:
    example = EXAMPLES.parent / "bedrock-assistant"
    snapshot = tmp_path / "snapshot.json"
    options = ["--manifest", str(example / "wardscape.yaml"), "-o", str(snapshot)]
    collected = runner.invoke(
        app, ["collect", "cloudformation", str(example / "template.yaml"), *options]
    )
    assert collected.exit_code == 0, collected.output
    assert json.loads(snapshot.read_text())["gaps"] == []
    assert runner.invoke(app, ["scan", str(snapshot), "--fail-on", "critical"]).exit_code == 1


def test_unreadable_manifest_exits_with_2(tmp_path: Path) -> None:
    template = EXAMPLES.parent / "bedrock-assistant" / "template.yaml"
    options = ["--manifest", str(tmp_path / "missing.yaml")]
    result = runner.invoke(app, ["collect", "cloudformation", str(template), *options])
    assert result.exit_code == 2
    assert "error:" in result.stderr


def test_bedrock_collector_without_boto3_exits_with_2(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def refuse(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "boto3" or name.startswith("botocore"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    result = runner.invoke(app, ["collect", "bedrock", "--region", "eu-central-1"])
    assert result.exit_code == 2
    assert "install wardscape[aws]" in result.stderr
    assert runner.invoke(app, ["scan", str(EXAMPLES / "vulnerable.json")]).exit_code == 0


def test_bedrock_collector_rejects_a_malformed_region_with_exit_2() -> None:
    result = runner.invoke(app, ["collect", "bedrock", "--region", "eu-central-1/../x"])
    assert result.exit_code == 2
    assert "region name" in result.stderr
    assert "../x" not in result.stderr


@pytest.mark.parametrize(
    ("profiles", "several", "chosen"),
    [
        (["--profile", "prod", "--profile", "dev"], True, ["prod", "dev"]),
        (["--profile", "prod", "--profile", "prod"], False, "prod"),
        (["--profile", "prod"], False, "prod"),
        ([], False, None),
    ],
)
def test_bedrock_collector_reads_several_accounts_only_for_distinct_profiles(
    monkeypatch: pytest.MonkeyPatch,
    profiles: list[str],
    several: bool,
    chosen: list[str] | str | None,
) -> None:
    """Repeating --profile with different names collects those accounts in one run."""
    calls: list[tuple[str, Any]] = []

    class Several:
        def __init__(self, names: list[str], regions: list[str]) -> None:
            calls.append(("several", names))

        def collect(self) -> Snapshot:
            return Snapshot(
                schema_version="0.8",
                collected_at=datetime(2026, 1, 1, tzinfo=UTC),
                source="bedrock",
                nodes=(),
                edges=(),
                gaps=(),
            )

    class Single(Several):
        def __init__(self, regions: list[str], name: str | None) -> None:
            calls.append(("single", name))

    monkeypatch.setattr("wardscape.cli.BedrockAccountsCollector", Several)
    monkeypatch.setattr("wardscape.cli.BedrockAccountCollector", Single)
    result = runner.invoke(app, ["collect", "bedrock", "--region", "eu-central-1", *profiles])
    assert result.exit_code == 0
    assert calls == [("several" if several else "single", chosen)]


def iam_template(statements: list[dict[str, Any]]) -> dict[str, Any]:
    """An agent that retrieves from a knowledge base whose documents are in a bucket."""
    index = {"Fn::GetAtt": ["Index", "KnowledgeBaseArn"]}
    return {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "contracts"}},
            "Index": {"Type": "AWS::Bedrock::KnowledgeBase", "Properties": {"Name": "contracts"}},
            "Docs": {
                "Type": "AWS::Bedrock::DataSource",
                "Properties": {
                    "Name": "docs",
                    "KnowledgeBaseId": {"Fn::GetAtt": ["Index", "KnowledgeBaseId"]},
                    "DataSourceConfiguration": {
                        "Type": "S3",
                        "S3Configuration": {"BucketArn": {"Fn::GetAtt": ["Bucket", "Arn"]}},
                    },
                },
            },
            "AgentRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "Policies": [
                        {
                            "PolicyName": "agent",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "bedrock:Retrieve",
                                        "Resource": index,
                                    },
                                    *statements,
                                ]
                            },
                        }
                    ]
                },
            },
            "Helper": {
                "Type": "AWS::Bedrock::Agent",
                "Properties": {
                    "AgentName": "helper",
                    "FoundationModel": "vendor.model-v1",
                    "AgentResourceRoleArn": {"Fn::GetAtt": ["AgentRole", "Arn"]},
                    "KnowledgeBases": [{"KnowledgeBaseId": {"Ref": "Index"}}],
                },
            },
        }
    }


def access_findings(tmp_path: Path, statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    template = write(tmp_path / "template.json", iam_template(statements))
    snapshot = str(tmp_path / "snapshot.json")
    assert (
        runner.invoke(app, ["collect", "cloudformation", template, "-o", snapshot]).exit_code == 0
    )
    result = runner.invoke(app, ["scan", snapshot, "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    return [item for item in report["findings"] if item["rule_id"] == "identity_with_excess_access"]


def test_role_that_reaches_an_unused_bucket_fails_from_the_template(tmp_path: Path) -> None:
    """Source: the task goal. Access comes from the policy in the template, not from a manifest."""
    bucket = {"Fn::GetAtt": ["Bucket", "Arn"]}
    (finding,) = access_findings(
        tmp_path,
        [
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": [bucket, {"Fn::Sub": "${Bucket.Arn}/*"}],
            }
        ],
    )
    assert finding["status"] == "fail"
    assert finding["message"] == "'AgentRole' has excess access to 'Bucket' (unused)."


def test_role_with_only_the_needed_access_is_unknown_not_pass(tmp_path: Path) -> None:
    """The bucket policy of a data store is not read, so the role cannot pass."""
    (finding,) = access_findings(tmp_path, [])
    assert finding["status"] == "unknown"
    assert finding["message"] == "The policies of 'AgentRole' are not fully known."


def test_condition_on_a_grant_never_gives_pass(tmp_path: Path) -> None:
    statement = {
        "Effect": "Allow",
        "Action": "bedrock:*",
        "Resource": {"Fn::GetAtt": ["Index", "KnowledgeBaseArn"]},
        "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
    }
    (finding,) = access_findings(tmp_path, [statement])
    assert finding["status"] != "pass"


LOOKUP = {"Fn::GetAtt": ["Lookup", "Arn"]}


def function_template(
    tool_statements: list[dict[str, Any]], invoked: Any = LOOKUP
) -> dict[str, Any]:
    """An agent whose action group the function Lookup runs as LookupRole.

    A permission lets Bedrock invoke the function that ``invoked`` names.
    """
    lookup = LOOKUP
    model = {
        "Fn::Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}::foundation-model/vendor.model-v1"
    }

    def role(statements: list[dict[str, Any]]) -> dict[str, Any]:
        policies = [{"PolicyName": "p", "PolicyDocument": {"Statement": statements}}]
        return {
            "Type": "AWS::IAM::Role",
            "Properties": {"Policies": policies if statements else []},
        }

    agent_statements = [
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": lookup},
    ]
    return {
        "Parameters": {"LookupName": {"Type": "String"}},
        "Resources": {
            "AgentRole": role(agent_statements),
            "LookupRole": role(tool_statements),
            "Lookup": {
                "Type": "AWS::Lambda::Function",
                "Properties": {"Role": {"Fn::GetAtt": ["LookupRole", "Arn"]}},
            },
            "BedrockInvokesLookup": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": invoked,
                    "Action": "lambda:InvokeFunction",
                    "Principal": "bedrock.amazonaws.com",
                    "SourceArn": {"Fn::GetAtt": ["Helper", "AgentArn"]},
                },
            },
            "Helper": {
                "Type": "AWS::Bedrock::Agent",
                "Properties": {
                    "AgentName": "helper",
                    "FoundationModel": "vendor.model-v1",
                    "AgentResourceRoleArn": {"Fn::GetAtt": ["AgentRole", "Arn"]},
                    "ActionGroups": [
                        {"ActionGroupName": "lookup", "ActionGroupExecutor": {"Lambda": lookup}}
                    ],
                },
            },
        },
    }


def function_findings(
    tmp_path: Path, tool_statements: list[dict[str, Any]], *options: str, invoked: Any = LOOKUP
) -> dict[str, dict[str, Any]]:
    template = write(tmp_path / "template.json", function_template(tool_statements, invoked))
    snapshot = str(tmp_path / "snapshot.json")
    collected = runner.invoke(
        app, ["collect", "cloudformation", template, *options, "-o", snapshot]
    )
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["scan", snapshot, "--format", "json"])
    report = json.loads(result.stdout)
    return {
        item["resource_id"]: item
        for item in report["findings"]
        if item["rule_id"] == "identity_with_excess_access"
    }


def test_role_that_can_change_the_code_of_its_tool_fails_from_the_template(
    tmp_path: Path,
) -> None:
    """Source: the task goal. lambda: actions are judged against the tool the function runs."""
    update = {
        "Effect": "Allow",
        "Action": "lambda:UpdateFunctionCode",
        "Resource": {"Fn::GetAtt": ["Lookup", "Arn"]},
    }
    findings = function_findings(tmp_path, [update])
    assert findings["identity/LookupRole"]["status"] == "fail"
    assert findings["identity/LookupRole"]["message"] == (
        "'LookupRole' has excess access to 'lookup' (has write, needs read)."
    )
    # Only Bedrock may invoke the function, so the agent role that only invokes it passes.
    assert findings["identity/AgentRole"]["status"] == "pass"


def test_manifest_that_states_the_roles_on_a_tool_lets_the_caller_pass(tmp_path: Path) -> None:
    manifest = tmp_path / "wardscape.yaml"
    manifest.write_text(
        "version: 1\nlast_reviewed: 2026-01-01\nmodels: {Helper: {}}\n"
        "tools: {Helper/lookup: {reads: [], writes: [], sends_to: []}}\n"
        "identities: {AgentRole: {roles: {Helper: read, Helper/lookup: read}}}\n"
    )
    # A permission on a function named at deployment may grant the role more.
    named_later = {"Ref": "LookupName"}
    findings = function_findings(tmp_path, [], "--manifest", str(manifest), invoked=named_later)
    assert findings["identity/AgentRole"]["status"] == "pass"


def test_bedrock_help_names_the_aws_extra() -> None:
    # The help renderer reads square brackets as markup and drops them unless escaped.
    result = runner.invoke(app, ["collect", "bedrock", "--help"])
    assert "Needs wardscape[aws]." in " ".join(result.stdout.split())


def test_collected_project_can_be_scanned_and_reports_what_it_could_not_read(
    tmp_path: Path,
) -> None:
    snapshot = tmp_path / "snapshot.json"
    project = EXAMPLES.parent / "support-agents"
    collected = runner.invoke(app, ["collect", "project", str(project), "-o", str(snapshot)])
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["scan", str(snapshot), "-f", "json", "--fail-on-unknown"])
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    # Triage, Billing, Researcher and Writer, the Concierge, Refunds and Escalations of desk.py, the
    # seven agents of refund_desk.py, the four of ops_assistant.py and the four of
    # catalog_assistant.py, the two of claims_desk.py, the two of returns_desk.py and the two of
    # ledger_desk.py, the two of policy_desk.py and the two of intake_desk.py.
    assert len(report["path_unjudged_agents"]) == 32
    # The helper and the subagent of ops_assistant.py state no memory. Packer of
    # catalog_assistant.py reads memory by a tool that is not from a library, and Pricing runs as a
    # tool with a session of its own. Pydantic AI has no session, so its memory is not read and
    # Claims and Adjuster of claims_desk.py keep the memory gaps, as do Inspector and Refunder of
    # returns_desk.py, because Agent Framework sessions are not read either, and Auditor and
    # Bookkeeper of ledger_desk.py, because smolagents memory is not read, and Appraiser and
    # Underwriter of policy_desk.py, because LlamaIndex memory is not read, and Receptionist and
    # Reviewer of intake_desk.py, because Semantic Kernel threads are not read.
    assert report["memory_unjudged_agents"] == [
        "agent/support-agents/Adjuster",
        "agent/support-agents/Appraiser",
        "agent/support-agents/Auditor",
        "agent/support-agents/Bookkeeper",
        "agent/support-agents/Claims",
        "agent/support-agents/Inspector",
        "agent/support-agents/Packer",
        "agent/support-agents/Pricing",
        "agent/support-agents/Receptionist",
        "agent/support-agents/Refunder",
        "agent/support-agents/Reviewer",
        "agent/support-agents/Underwriter",
        "agent/support-agents/helper",
        "agent/support-agents/reviewer",
    ]
    assert any(gap["scope"].endswith("tickets.provides") for gap in report["gaps"])


def test_collect_project_exits_with_2_for_a_missing_path(tmp_path: Path) -> None:
    result = runner.invoke(app, ["collect", "project", str(tmp_path / "missing")])
    assert result.exit_code == 2


def test_saved_tool_lists_let_the_rules_judge_the_servers_of_the_example(tmp_path: Path) -> None:
    # docs/specs/mcp-server-tools.md, acceptance criteria.
    project = EXAMPLES.parent / "support-agents"
    snapshot = tmp_path / "snapshot.json"
    collected = runner.invoke(
        app,
        [
            "collect",
            "project",
            str(project),
            "--mcp-tools",
            str(project / "mcp-tools"),
            "-o",
            str(snapshot),
        ],
    )
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["scan", str(snapshot), "-f", "json"])
    findings = json.loads(result.stdout)["findings"]

    def statuses(rule: str) -> dict[str, str]:
        return {item["resource_id"]: item["status"] for item in findings if item["rule_id"] == rule}

    assert statuses("mcp_server_not_pinned") == {
        "mcp/support-agents/tickets": "pass",
        "mcp/support-agents/web-search": "fail",
        # desk.py: a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/orders": "pass",
        "mcp/support-agents/scraper": "fail",
        "mcp/support-agents/partner": "unknown",
        # The MultiServerMCPClient of refund_desk.py: pinned, not pinned and remote.
        "mcp/support-agents/ledger": "pass",
        "mcp/support-agents/carrier": "fail",
        "mcp/support-agents/policy": "unknown",
        # claims_desk.py (Pydantic AI): a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/claims_ledger": "pass",
        "mcp/support-agents/claims_notes": "fail",
        "mcp/support-agents/claims_partner": "unknown",
        # returns_desk.py (Agent Framework): a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/returns_labels": "pass",
        "mcp/support-agents/returns_warehouse": "fail",
        "mcp/support-agents/returns_courier": "unknown",
        # ledger_desk.py (smolagents): a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/ledger_audit": "pass",
        "mcp/support-agents/ledger_reports": "fail",
        "mcp/support-agents/ledger_rates": "unknown",
        # policy_desk.py (LlamaIndex): a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/policy_audit": "pass",
        "mcp/support-agents/policy_reports": "fail",
        "mcp/support-agents/policy_rates": "unknown",
        # intake_desk.py (Semantic Kernel): a pinned launcher, an unpinned one and a remote server.
        "mcp/support-agents/intake_audit": "pass",
        "mcp/support-agents/intake_reports": "fail",
        "mcp/support-agents/intake_rates": "unknown",
    }
    # ledger_desk.py: Bookkeeper authorizes every import in the local interpreter.
    assert statuses("unconfined_code_execution") == {"tool/support-agents/python_executor": "fail"}
    unapproved = statuses("irreversible_tool_without_approval")
    mcp = {key: value for key, value in unapproved.items() if "/tickets/" in key}
    assert mcp == {"tool/support-agents/tickets/delete_ticket": "unknown"}


def test_collect_project_exits_with_2_for_a_missing_tool_list_directory(tmp_path: Path) -> None:
    project = EXAMPLES.parent / "support-agents"
    result = runner.invoke(
        app, ["collect", "project", str(project), "--mcp-tools", str(tmp_path / "missing")]
    )
    assert result.exit_code == 2
