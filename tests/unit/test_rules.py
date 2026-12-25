import copy
from typing import Any

import pytest

from wardscape.checks.registry import load_rules
from wardscape.engine import Report, analyze
from wardscape.model.finding import Finding, Fix, Status
from wardscape.model.nodes import Provenance
from wardscape.model.snapshot import Snapshot

TOOL_RULE = "irreversible_tool_without_approval"
PATH_RULE = "untrusted_input_to_business_write"
SEND_RULE = "untrusted_input_to_external_channel"
TENANT_RULE = "retrieval_without_tenant_isolation"
SEPARATION_RULE = "untrusted_content_not_separated"
USER_RULE = "agent_bypasses_user_permissions"
SHARED_RULE = "identity_shared_between_agents"
ACCESS_RULE = "identity_with_excess_access"
CODE_RULE = "unconfined_code_execution"


def run(data: dict[str, Any]) -> Report:
    return analyze(Snapshot.model_validate(data))


def node(data: dict[str, Any], node_id: str) -> dict[str, Any]:
    return next(item for item in data["nodes"] if item["id"] == node_id)


def for_resource(report: Report, resource_id: str) -> list[Finding]:
    return [item for item in report.findings if item.resource_id == resource_id]


def role(data: dict[str, Any], source: str, target: str) -> dict[str, Any]:
    return next(
        item
        for item in data["edges"]
        if (item["source"], item["target"], item["kind"]) == (source, target, "has_role_on")
    )


def update_tool(data: dict[str, Any]) -> dict[str, Any]:
    return node(data, "tool/update-credit-terms")


def add_code_tool(data: dict[str, Any], **boundary: Any) -> None:
    """Add a tool that runs code written by the model, which the credit assistant calls.

    A person approves each call. A boundary left out is not stated.
    """
    data["nodes"].append(
        {
            "kind": "tool",
            "id": "tool/shell",
            "name": "Shell",
            "provenance": "declared",
            "effect": "code_execution",
            **{name: value for name, value in boundary.items() if value is not None},
        }
    )
    data["edges"].append(
        {
            "source": "agent/credit-assistant",
            "target": "tool/shell",
            "kind": "can_invoke",
            "provenance": "declared",
            "approval": "human",
        }
    )


def call(data: dict[str, Any], agent_id: str, tool_id: str) -> dict[str, Any]:
    """The relationship through which an agent calls a tool."""
    return next(
        item
        for item in data["edges"]
        if (item["source"], item["target"], item["kind"]) == (agent_id, tool_id, "can_invoke")
    )


def apply(data: dict[str, Any], fix: Fix) -> None:
    """Make the change that a fix proposes."""
    if fix.source is None:
        node(data, fix.node_id)[fix.attribute] = fix.value
        return
    call(data, fix.source, fix.node_id)[fix.attribute] = fix.value


def results(report: Report, rule_id: str) -> list[Finding]:
    return [item for item in report.findings if item.rule_id == rule_id]


def statuses(report: Report, rule_id: str) -> set[Status]:
    return {item.status for item in results(report, rule_id)}


def test_every_rule_has_a_framework_reference() -> None:
    unmapped = {rule.metadata.id for rule in load_rules() if not rule.references}
    assert unmapped == set()


def test_missing_approval_fails_both_rules(hardened: dict[str, Any]) -> None:
    assert not run(hardened).with_status(Status.FAIL)
    call(hardened, "agent/credit-assistant", "tool/update-credit-terms")["approval"] = "none"
    report = run(hardened)
    assert {item.resource_id for item in report.with_status(Status.FAIL)} == {
        "tool/update-credit-terms",
        "system/credit-api",
    }
    assert statuses(report, PATH_RULE) == {Status.FAIL}


def test_unknown_approval_is_not_a_pass(hardened: dict[str, Any]) -> None:
    del call(hardened, "agent/credit-assistant", "tool/update-credit-terms")["approval"]
    report = run(hardened)
    assert [item.status for item in for_resource(report, "tool/update-credit-terms")] == ["unknown"]
    assert statuses(report, PATH_RULE) == {Status.UNKNOWN}
    assert report.is_incomplete


def test_unknown_effect_is_not_a_pass(vulnerable: dict[str, Any]) -> None:
    del update_tool(vulnerable)["effect"]
    (finding,) = for_resource(run(vulnerable), "tool/update-credit-terms")
    assert finding.status is Status.UNKNOWN


def test_unknown_trust_is_not_a_pass(vulnerable: dict[str, Any]) -> None:
    del node(vulnerable, "input/customer-email")["trust"]
    report = run(vulnerable)
    by_source = {item.path[0].node_id: item.status for item in results(report, PATH_RULE)}
    assert by_source == {
        "input/customer-email": Status.UNKNOWN,
        "input/customer-documents": Status.FAIL,
    }


def test_trusted_input_is_not_reported(vulnerable: dict[str, Any]) -> None:
    for item in vulnerable["nodes"]:
        if item["kind"] == "external_input":
            item["trust"] = "trusted"
    assert results(run(vulnerable), PATH_RULE) == []


def test_reversible_write_is_only_a_path_finding(vulnerable: dict[str, Any]) -> None:
    update_tool(vulnerable)["effect"] = "write"
    report = run(vulnerable)
    assert for_resource(report, "tool/update-credit-terms") == []
    assert statuses(report, PATH_RULE) == {Status.FAIL}


def test_user_authorization_does_not_resolve_the_write_path(vulnerable: dict[str, Any]) -> None:
    # It limits the damage to what the user may do, but the user never asked for the change.
    update_tool(vulnerable)["per_user_authorization"] = True
    assert statuses(run(vulnerable), PATH_RULE) == {Status.FAIL}


@pytest.mark.parametrize(
    ("value", "expected", "clause"),
    [
        ("human", Status.PASS, "person approves each call"),
        ("none", Status.FAIL, "nothing stops a call"),
        ("model", Status.FAIL, "a model reviews calls"),
        ("some_calls", Status.FAIL, "only some calls reach a person"),
        (None, Status.UNKNOWN, "who approves calls"),
    ],
)
def test_each_approval_value_is_named(
    hardened: dict[str, Any], value: str | None, expected: Status, clause: str
) -> None:
    # Recipients stay unrestricted, so that the approval alone decides the external channel.
    node(hardened, "destination/email")["recipients_restricted"] = False
    for tool_id in ("tool/update-credit-terms", "tool/send-email"):
        call(hardened, "agent/credit-assistant", tool_id)["approval"] = value
    for rule_id in (PATH_RULE, SEND_RULE, TOOL_RULE):
        findings = results(run(hardened), rule_id)
        assert [item.status for item in findings] == [expected] * 2, rule_id
        assert all(clause in item.message.lower() for item in findings), rule_id


def test_agents_with_different_approval_are_reported_separately(vulnerable: dict[str, Any]) -> None:
    vulnerable["nodes"].append(
        {"kind": "agent", "id": "agent/reviewer", "name": "Reviewer", "provenance": "declared"}
    )
    vulnerable["edges"].append(
        {
            "source": "agent/reviewer",
            "target": "tool/update-credit-terms",
            "kind": "can_invoke",
            "provenance": "declared",
            "approval": "human",
        }
    )
    findings = [
        item
        for item in results(run(vulnerable), TOOL_RULE)
        if item.resource_id == "tool/update-credit-terms"
    ]
    assert {item.path[0].node_id: item.status for item in findings} == {
        "agent/credit-assistant": Status.FAIL,
        "agent/reviewer": Status.PASS,
    }
    assert len({item.fingerprint for item in findings}) == 2


def test_tool_no_agent_can_call_is_not_reported(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"] = [
        edge for edge in vulnerable["edges"] if edge["target"] != "tool/update-credit-terms"
    ]
    report = run(vulnerable)
    assert for_resource(report, "tool/update-credit-terms") == []
    assert results(report, PATH_RULE) == []


def test_agents_sharing_a_tool_are_reported_separately(vulnerable: dict[str, Any]) -> None:
    vulnerable["nodes"].append(
        {"kind": "agent", "id": "agent/second", "name": "Second", "provenance": "observed"}
    )
    for kind, target in (
        ("ingests", "input/customer-email"),
        ("can_invoke", "tool/update-credit-terms"),
    ):
        vulnerable["edges"].append(
            {"source": "agent/second", "target": target, "kind": kind, "provenance": "observed"}
        )
    agents = {item.path[-3].node_id for item in results(run(vulnerable), PATH_RULE)}
    assert agents == {"agent/credit-assistant", "agent/second"}


def test_result_does_not_depend_on_input_order(vulnerable: dict[str, Any]) -> None:
    expected = run(vulnerable)
    vulnerable["nodes"].reverse()
    vulnerable["edges"].reverse()
    assert run(vulnerable) == expected


def test_fingerprint_survives_renaming_and_fixing(
    vulnerable: dict[str, Any],
    hardened: dict[str, Any],
    reviewed_vulnerable_findings: list[dict[str, Any]],
) -> None:
    update_tool(hardened)["name"] = "Renamed"
    before = {item.fingerprint for item in run(vulnerable).findings}
    after = {item.fingerprint for item in run(hardened).findings}
    # The hardened variant adds one identity, which two rules evaluate.
    assert before < after
    assert len(before) == len(reviewed_vulnerable_findings)


def test_retrieval_path_shows_every_hop_and_provenance(vulnerable: dict[str, Any]) -> None:
    for edge in vulnerable["edges"]:
        if edge["kind"] == "retrieves_from":
            edge["provenance"] = "observed"
    path = next(
        item.path
        for item in results(run(vulnerable), PATH_RULE)
        if item.path[0].node_id == "input/customer-documents"
    )
    assert [(step.node_id, step.link_provenance) for step in path] == [
        ("input/customer-documents", None),
        ("index/contracts", "declared"),
        ("agent/credit-assistant", "observed"),
        ("tool/update-credit-terms", "declared"),
        ("system/credit-api", "declared"),
    ]


@pytest.mark.parametrize("gaps", [[], [{"scope": "identities", "reason": "access denied"}]])
def test_collection_gaps_make_a_report_incomplete(
    hardened: dict[str, Any], gaps: list[dict[str, str]]
) -> None:
    hardened["gaps"] = gaps
    assert run(hardened).is_incomplete is bool(gaps)


def weaken_sending(data: dict[str, Any]) -> None:
    """Remove both controls that protect the external channel."""
    call(data, "agent/credit-assistant", "tool/send-email")["approval"] = "none"
    node(data, "destination/email")["recipients_restricted"] = False


def test_external_channel_fails_only_without_both_controls(hardened: dict[str, Any]) -> None:
    weaken_sending(hardened)
    assert statuses(run(hardened), SEND_RULE) == {Status.FAIL}
    node(hardened, "destination/email")["recipients_restricted"] = True
    assert statuses(run(hardened), SEND_RULE) == {Status.PASS}
    node(hardened, "destination/email")["recipients_restricted"] = False
    call(hardened, "agent/credit-assistant", "tool/send-email")["approval"] = "human"
    assert statuses(run(hardened), SEND_RULE) == {Status.PASS}


@pytest.mark.parametrize(
    ("node_id", "field"),
    [
        ("destination/email", "recipients_restricted"),
        ("store/contracts", "sensitivity"),
    ],
)
def test_external_channel_reports_missing_facts(
    vulnerable: dict[str, Any], node_id: str, field: str
) -> None:
    del node(vulnerable, node_id)[field]
    assert statuses(run(vulnerable), SEND_RULE) == {Status.UNKNOWN}


def test_external_channel_reports_a_missing_approval(vulnerable: dict[str, Any]) -> None:
    del call(vulnerable, "agent/credit-assistant", "tool/send-email")["approval"]
    assert statuses(run(vulnerable), SEND_RULE) == {Status.UNKNOWN}


def test_external_channel_needs_non_public_data(vulnerable: dict[str, Any]) -> None:
    node(vulnerable, "store/contracts")["sensitivity"] = "public"
    assert results(run(vulnerable), SEND_RULE) == []


def test_external_channel_sees_data_behind_an_index(vulnerable: dict[str, Any]) -> None:
    for edge in vulnerable["edges"]:
        if edge["kind"] == "reads":
            edge.update(source="index/contracts", kind="ingests")
    assert statuses(run(vulnerable), SEND_RULE) == {Status.FAIL}


def test_external_channel_ignores_data_of_other_agents(vulnerable: dict[str, Any]) -> None:
    vulnerable["nodes"].append(
        {"kind": "agent", "id": "agent/reader", "name": "Reader", "provenance": "declared"}
    )
    for edge in vulnerable["edges"]:
        if edge["target"] == "tool/lookup-contract" and edge["source"] != "agent/report-assistant":
            edge["source"] = "agent/reader"
    assert results(run(vulnerable), SEND_RULE) == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("enforced", {Status.PASS}),
        ("not_enforced", {Status.FAIL}),
        (None, {Status.UNKNOWN}),
        ("single_tenant", set[Status]()),
    ],
)
def test_tenant_isolation(
    hardened: dict[str, Any], value: str | None, expected: set[Status]
) -> None:
    node(hardened, "index/contracts")["tenant_isolation"] = value
    assert statuses(run(hardened), TENANT_RULE) == expected


@pytest.mark.parametrize(
    ("value", "expected"), [(True, Status.PASS), (False, Status.FAIL), (None, Status.UNKNOWN)]
)
def test_content_separation(hardened: dict[str, Any], value: bool | None, expected: Status) -> None:
    node(hardened, "index/contracts")["separates_untrusted_content"] = value
    assert statuses(run(hardened), SEPARATION_RULE) == {expected}


def test_content_separation_depends_on_input_trust(vulnerable: dict[str, Any]) -> None:
    documents = node(vulnerable, "input/customer-documents")
    del documents["trust"]
    assert statuses(run(vulnerable), SEPARATION_RULE) == {Status.UNKNOWN}
    documents["trust"] = "trusted"
    assert results(run(vulnerable), SEPARATION_RULE) == []


def test_unused_index_is_not_reported(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"] = [edge for edge in vulnerable["edges"] if edge["kind"] != "retrieves_from"]
    report = run(vulnerable)
    assert results(report, TENANT_RULE) == results(report, SEPARATION_RULE) == []


@pytest.mark.parametrize(
    ("value", "expected"), [(True, Status.PASS), (False, Status.FAIL), (None, Status.UNKNOWN)]
)
def test_user_permissions(hardened: dict[str, Any], value: bool | None, expected: Status) -> None:
    node(hardened, "tool/lookup-contract")["per_user_authorization"] = value
    (finding,) = results(run(hardened), USER_RULE)
    assert finding.status is expected
    assert [step.node_id for step in finding.path] == [
        "users/sales",
        "agent/credit-assistant",
        "tool/lookup-contract",
        "store/contracts",
    ]


def test_user_permissions_cover_retrieval(vulnerable: dict[str, Any]) -> None:
    for edge in vulnerable["edges"]:
        if edge["kind"] == "reads":
            edge.update(source="index/contracts", kind="ingests")
    (finding,) = results(run(vulnerable), USER_RULE)
    assert finding.status is Status.FAIL
    assert finding.path[2].node_id == "index/contracts"


def test_users_with_their_own_role_are_not_reported(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"].append(
        {
            "source": "users/sales",
            "target": "store/contracts",
            "kind": "has_role_on",
            "provenance": "declared",
            "access": "read",
        }
    )
    assert results(run(vulnerable), USER_RULE) == []


def test_unknown_sensitivity_leaves_user_access_open(vulnerable: dict[str, Any]) -> None:
    del node(vulnerable, "store/contracts")["sensitivity"]
    assert statuses(run(vulnerable), USER_RULE) == {Status.UNKNOWN}


def test_shared_identity(vulnerable: dict[str, Any], hardened: dict[str, Any]) -> None:
    (finding,) = results(run(vulnerable), SHARED_RULE)
    assert finding.status is Status.FAIL
    assert "'Credit assistant', 'Report assistant'" in finding.message
    assert statuses(run(hardened), SHARED_RULE) == {Status.PASS}


@pytest.mark.parametrize(
    ("access", "expected"),
    [
        ("admin", Status.FAIL),
        ("write", Status.PASS),
        ("read", Status.PASS),
        (None, Status.UNKNOWN),
    ],
)
def test_access_level(hardened: dict[str, Any], access: str | None, expected: Status) -> None:
    role(hardened, "identity/credit-assistant", "system/credit-api")["access"] = access
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found == {
        "identity/credit-assistant": expected,
        "identity/report-assistant": Status.PASS,
    }


def test_unused_role_is_excess_even_if_its_level_is_unknown(hardened: dict[str, Any]) -> None:
    hardened["edges"].append(
        {
            "source": "identity/report-assistant",
            "target": "system/credit-api",
            "kind": "has_role_on",
            "provenance": "observed",
        }
    )
    failed = [item for item in results(run(hardened), ACCESS_RULE) if item.status is Status.FAIL]
    assert [item.message for item in failed] == [
        "'Report assistant identity' has excess access to 'Credit API' (unused)."
    ]


def roles_gap(data: dict[str, Any], identity: str) -> None:
    data.setdefault("gaps", []).append(
        {"scope": f"{identity}.roles", "reason": "a statement has a condition"}
    )


def test_policies_that_are_not_fully_known_never_pass(hardened: dict[str, Any]) -> None:
    """Spec 5: an identity with a gap for its roles is unknown where it would pass."""
    roles_gap(hardened, "identity/credit-assistant")
    found = {item.resource_id: item for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/credit-assistant"].status is Status.UNKNOWN
    assert found["identity/credit-assistant"].message == (
        "The policies of 'Credit assistant identity' are not fully known."
    )
    assert found["identity/report-assistant"].status is Status.PASS


def test_excess_access_still_fails_when_policies_are_not_fully_known(
    hardened: dict[str, Any],
) -> None:
    role(hardened, "identity/credit-assistant", "system/credit-api")["access"] = "admin"
    roles_gap(hardened, "identity/credit-assistant")
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/credit-assistant"] is Status.FAIL


def test_identity_without_known_roles_and_a_gap_is_unknown(hardened: dict[str, Any]) -> None:
    """Spec 5: a role that could not be read does not disappear from the report."""
    hardened["edges"] = [
        edge
        for edge in hardened["edges"]
        if not (edge["kind"] == "has_role_on" and edge["source"] == "identity/credit-assistant")
    ]
    assert "identity/credit-assistant" not in {
        item.resource_id for item in results(run(hardened), ACCESS_RULE)
    }
    roles_gap(hardened, "identity/credit-assistant")
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/credit-assistant"] is Status.UNKNOWN


def use_gap(data: dict[str, Any], agent: str, field: str) -> None:
    data.setdefault("gaps", []).append(
        {"scope": f"{agent}.{field}", "reason": "the code of the runtime is not read"}
    )


def grant(data: dict[str, Any], identity: str, target: str, access: str | None) -> None:
    edge = {"source": identity, "target": target, "kind": "has_role_on", "provenance": "observed"}
    data["edges"].append(edge if access is None else {**edge, "access": access})


def report_assistant_result(data: dict[str, Any]) -> Finding:
    found = {item.resource_id: item for item in results(run(data), ACCESS_RULE)}
    return found["identity/report-assistant"]


@pytest.mark.parametrize("access", ["read", None])
def test_access_to_knowledge_of_unknown_use_is_unknown_not_unused(
    hardened: dict[str, Any], access: str | None
) -> None:
    """Spec 8: an agent whose knowledge is a gap may retrieve from any knowledge base."""
    grant(hardened, "identity/report-assistant", "index/contracts", access)
    assert report_assistant_result(hardened).status is Status.FAIL
    use_gap(hardened, "agent/report-assistant", "knowledge")
    result = report_assistant_result(hardened)
    assert result.status is Status.UNKNOWN
    assert result.message == (
        "Whether the agents of 'Report assistant identity' use 'Contract index' is not known."
    )


def test_access_to_a_model_of_unknown_use_is_unknown_not_unused(hardened: dict[str, Any]) -> None:
    hardened["nodes"].append(
        {"kind": "model_deployment", "id": "model/other", "name": "Other", "provenance": "observed"}
    )
    grant(hardened, "identity/report-assistant", "model/other", "read")
    assert report_assistant_result(hardened).status is Status.FAIL
    use_gap(hardened, "agent/report-assistant", "models")
    assert report_assistant_result(hardened).status is Status.UNKNOWN


@pytest.mark.parametrize("access", ["write", "admin"])
def test_more_than_read_on_a_resource_of_unknown_use_is_excess(
    hardened: dict[str, Any], access: str
) -> None:
    """Spec 8: agents use models and knowledge by reading, so more exceeds any such use."""
    grant(hardened, "identity/report-assistant", "index/contracts", access)
    use_gap(hardened, "agent/report-assistant", "knowledge")
    result = report_assistant_result(hardened)
    assert result.status is Status.FAIL
    assert result.message == (
        "'Report assistant identity' has excess access to "
        f"'Contract index' (has {access}, needs read at most)."
    )


def test_unknown_use_of_one_kind_leaves_other_unused_access_excess(
    hardened: dict[str, Any],
) -> None:
    """Spec 8: a gap for models says nothing about knowledge bases or business systems."""
    grant(hardened, "identity/report-assistant", "index/contracts", "read")
    grant(hardened, "identity/report-assistant", "system/credit-api", "read")
    use_gap(hardened, "agent/report-assistant", "models")
    result = report_assistant_result(hardened)
    assert result.status is Status.FAIL
    assert result.message == (
        "'Report assistant identity' has excess access to "
        "'Contract index' (unused), 'Credit API' (unused)."
    )
    use_gap(hardened, "agent/report-assistant", "knowledge")
    assert report_assistant_result(hardened).message == (
        "'Report assistant identity' has excess access to 'Credit API' (unused)."
    )


def test_unknown_use_of_an_agent_does_not_extend_to_the_identity_of_its_tool(
    hardened: dict[str, Any],
) -> None:
    """Spec 8: a tool with its own identity does not retrieve through its agent."""
    hardened["nodes"].append(
        {"kind": "identity", "id": "identity/tool", "name": "Tool", "provenance": "declared"}
    )
    hardened["edges"].append(
        {
            "source": "tool/lookup-contract",
            "target": "identity/tool",
            "kind": "runs_as",
            "provenance": "declared",
        }
    )
    grant(hardened, "identity/tool", "index/contracts", "read")
    use_gap(hardened, "agent/report-assistant", "knowledge")
    found = {item.resource_id: item for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/tool"].status is Status.FAIL


def test_unknown_use_and_unknown_level_are_both_named(hardened: dict[str, Any]) -> None:
    grant(hardened, "identity/report-assistant", "index/contracts", "read")
    role(hardened, "identity/report-assistant", "model/chat")["access"] = None
    use_gap(hardened, "agent/report-assistant", "knowledge")
    assert report_assistant_result(hardened).message == (
        "The access of 'Report assistant identity' to 'Chat model' is not known. "
        "Whether the agents of 'Report assistant identity' use 'Contract index' is not known."
    )


def test_tool_identity_replaces_agent_identity(hardened: dict[str, Any]) -> None:
    hardened["nodes"].append(
        {"kind": "identity", "id": "identity/tool", "name": "Tool", "provenance": "declared"}
    )
    hardened["edges"].append(
        {
            "source": "tool/update-credit-terms",
            "target": "identity/tool",
            "kind": "runs_as",
            "provenance": "declared",
        }
    )
    role(hardened, "identity/credit-assistant", "system/credit-api")["source"] = "identity/tool"
    assert statuses(run(hardened), ACCESS_RULE) == {Status.PASS}


def tool_role(data: dict[str, Any], identity: str, tool: str, access: str | None) -> None:
    """A role on a tool: access to the code that runs it, such as a Lambda function."""
    data["edges"].append(
        {
            "source": identity,
            "target": tool,
            "kind": "has_role_on",
            "provenance": "observed",
            **({"access": access} if access else {}),
        }
    )


def test_calling_a_tool_needs_read_on_it(hardened: dict[str, Any]) -> None:
    """Spec 5: an agent that can call a tool uses it, as it uses its model."""
    tool_role(hardened, "identity/credit-assistant", "tool/update-credit-terms", "read")
    assert statuses(run(hardened), ACCESS_RULE) == {Status.PASS}


@pytest.mark.parametrize("access", ["write", "admin"])
def test_changing_a_tool_is_excess_for_its_caller(hardened: dict[str, Any], access: str) -> None:
    tool_role(hardened, "identity/credit-assistant", "tool/update-credit-terms", access)
    found = {item.resource_id: item for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/credit-assistant"].status is Status.FAIL
    assert found["identity/credit-assistant"].message == (
        "'Credit assistant identity' has excess access to "
        f"'Update credit terms' (has {access}, needs read)."
    )


def test_a_role_on_a_tool_that_no_agent_of_the_identity_calls_is_unused(
    hardened: dict[str, Any],
) -> None:
    tool_role(hardened, "identity/report-assistant", "tool/update-credit-terms", "read")
    found = {item.resource_id: item for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/report-assistant"].status is Status.FAIL
    assert found["identity/report-assistant"].message == (
        "'Report assistant identity' has excess access to 'Update credit terms' (unused)."
    )


@pytest.mark.parametrize(("access", "status"), [("read", Status.UNKNOWN), ("write", Status.FAIL)])
def test_a_role_on_a_tool_of_an_agent_whose_tools_are_unknown_is_not_unused(
    hardened: dict[str, Any], access: str, status: Status
) -> None:
    """Spec 8: the code of a runtime may call any tool, and calling one needs read."""
    tool_role(hardened, "identity/report-assistant", "tool/update-credit-terms", access)
    use_gap(hardened, "agent/report-assistant", "tools")
    result = report_assistant_result(hardened)
    assert result.status is status
    if status is Status.FAIL:
        assert result.message == (
            "'Report assistant identity' has excess access to "
            "'Update credit terms' (has write, needs read at most)."
        )


def test_unknown_access_to_a_called_tool_is_unknown(hardened: dict[str, Any]) -> None:
    tool_role(hardened, "identity/credit-assistant", "tool/update-credit-terms", None)
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/credit-assistant"] is Status.UNKNOWN


def test_a_tool_needs_read_on_itself_and_nothing_more(hardened: dict[str, Any]) -> None:
    """Spec 5: the identity a tool runs as may call it, as a gateway calls its function."""
    hardened["nodes"].append(
        {"kind": "identity", "id": "identity/tool", "name": "Tool", "provenance": "declared"}
    )
    hardened["edges"].append(
        {
            "source": "tool/update-credit-terms",
            "target": "identity/tool",
            "kind": "runs_as",
            "provenance": "declared",
        }
    )
    role(hardened, "identity/credit-assistant", "system/credit-api")["source"] = "identity/tool"
    tool_role(hardened, "identity/tool", "tool/update-credit-terms", "read")
    assert statuses(run(hardened), ACCESS_RULE) == {Status.PASS}
    role(hardened, "identity/tool", "tool/update-credit-terms")["access"] = "write"
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/tool"] is Status.FAIL


@pytest.mark.parametrize("file_access", ["none", "limited", "full", None])
@pytest.mark.parametrize("network_access", ["blocked", "restricted", "open", None])
def test_boundary_of_code_run_by_the_model(
    hardened: dict[str, Any], file_access: str | None, network_access: str | None
) -> None:
    add_code_tool(hardened, file_access=file_access, network_access=network_access)
    (finding,) = results(run(hardened), CODE_RULE)
    if file_access == "full" or network_access == "open":
        expected = Status.FAIL
    elif file_access is None or network_access is None:
        expected = Status.UNKNOWN
    else:
        expected = Status.PASS
    # A person approves each call, which does not confine the code.
    assert (finding.resource_id, finding.status, finding.fixes) == ("tool/shell", expected, ())


def test_unconfined_code_names_what_is_open(hardened: dict[str, Any]) -> None:
    add_code_tool(hardened, file_access="full", network_access="open")
    (finding,) = results(run(hardened), CODE_RULE)
    assert finding.message == (
        "'Shell' runs code written by the model: the code can change any file its identity can; "
        "the code can reach any host."
    )


def test_a_boundary_left_out_is_unknown(hardened: dict[str, Any]) -> None:
    add_code_tool(hardened, file_access="limited")
    (finding,) = results(run(hardened), CODE_RULE)
    assert finding.status is Status.UNKNOWN
    assert finding.message == (
        "'Shell' runs code written by the model: the code can change only files inside defined "
        "roots; it is not known whether the code can reach the network."
    )


def test_code_tool_no_agent_can_call_is_not_reported(vulnerable: dict[str, Any]) -> None:
    add_code_tool(vulnerable, file_access="full", network_access="open")
    vulnerable["edges"].remove(call(vulnerable, "agent/credit-assistant", "tool/shell"))
    assert results(run(vulnerable), CODE_RULE) == []


@pytest.mark.parametrize(
    ("approval", "expected", "message"),
    [
        ("human", Status.PASS, "A person approves each call of 'Shell' by 'Credit assistant'."),
        (
            "none",
            Status.FAIL,
            "'Credit assistant' can run code through 'Shell' and nothing stops a call.",
        ),
        (
            None,
            Status.UNKNOWN,
            "It is not known who approves calls of 'Shell' by 'Credit assistant'.",
        ),
    ],
)
def test_code_needs_a_person_like_an_irreversible_tool(
    hardened: dict[str, Any], approval: str | None, expected: Status, message: str
) -> None:
    add_code_tool(hardened, file_access="limited", network_access="blocked")
    edge = call(hardened, "agent/credit-assistant", "tool/shell")
    if approval is None:
        del edge["approval"]
    else:
        edge["approval"] = approval
    (finding,) = [
        item for item in results(run(hardened), TOOL_RULE) if item.resource_id == "tool/shell"
    ]
    assert (finding.status, finding.message) == (expected, message)


def test_access_that_code_needs_is_not_derived(hardened: dict[str, Any]) -> None:
    add_code_tool(hardened)
    found = {item.resource_id: item for item in results(run(hardened), ACCESS_RULE)}
    assert found["identity/report-assistant"].status is Status.PASS
    finding = found["identity/credit-assistant"]
    assert (finding.status, finding.message) == (
        Status.UNKNOWN,
        "'Credit assistant identity' runs code written by the model through 'Shell', so the access "
        "it needs cannot be derived.",
    )


def test_code_with_its_own_identity_is_not_derived_from_its_agent(hardened: dict[str, Any]) -> None:
    add_code_tool(hardened)
    hardened["nodes"].append(
        {"kind": "identity", "id": "identity/shell", "name": "Shell", "provenance": "declared"}
    )
    for edge in (
        {"source": "tool/shell", "target": "identity/shell", "kind": "runs_as"},
        {
            "source": "identity/shell",
            "target": "system/credit-api",
            "kind": "has_role_on",
            "access": "admin",
        },
    ):
        hardened["edges"].append({"provenance": "declared", **edge})
    found = {item.resource_id: item.status for item in results(run(hardened), ACCESS_RULE)}
    assert found == {
        "identity/credit-assistant": Status.PASS,
        "identity/report-assistant": Status.PASS,
        "identity/shell": Status.UNKNOWN,
    }


@pytest.mark.parametrize(
    ("rule_id", "node_id", "field", "safe"),
    [
        ("model_without_prompt_attack_filter", "model/chat", "prompt_attack_filter", True),
        ("agent_without_audit_logging", "agent/credit-assistant", "audit_logging", True),
        ("shared_key_access_enabled", "model/chat", "key_access_enabled", False),
        ("shared_key_access_enabled", "index/contracts", "key_access_enabled", False),
    ],
)
def test_configuration_rules(
    hardened: dict[str, Any], rule_id: str, node_id: str, field: str, safe: bool
) -> None:
    for value, expected in ((safe, Status.PASS), (not safe, Status.FAIL), (None, Status.UNKNOWN)):
        node(hardened, node_id)[field] = value
        (finding,) = [
            item for item in results(run(hardened), rule_id) if item.resource_id == node_id
        ]
        assert finding.status is expected


def test_unused_model_needs_no_filter(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"] = [edge for edge in vulnerable["edges"] if edge["kind"] != "uses_model"]
    assert results(run(vulnerable), "model_without_prompt_attack_filter") == []


# Network exposure, request logging and threat protection of model deployments
# (docs/specs/deployment-exposure-rules.md)

DEPLOYMENT_RULES = {
    "model_without_network_restriction": ("network_exposure", "public"),
    "model_without_request_logging": ("request_logging", False),
    "model_without_threat_protection": ("threat_protection", False),
}


@pytest.mark.parametrize(
    ("rule_id", "value", "expected"),
    [
        ("model_without_network_restriction", "public", Status.FAIL),
        ("model_without_network_restriction", "restricted", Status.PASS),
        ("model_without_network_restriction", "private", Status.PASS),
        ("model_without_network_restriction", None, Status.UNKNOWN),
        ("model_without_request_logging", False, Status.FAIL),
        ("model_without_request_logging", True, Status.PASS),
        ("model_without_request_logging", None, Status.UNKNOWN),
        ("model_without_threat_protection", False, Status.FAIL),
        ("model_without_threat_protection", True, Status.PASS),
        ("model_without_threat_protection", None, Status.UNKNOWN),
    ],
)
def test_deployment_settings_give_the_status_of_the_design_table(
    hardened: dict[str, Any], rule_id: str, value: str | bool | None, expected: Status
) -> None:
    field, _ = DEPLOYMENT_RULES[rule_id]
    model = node(hardened, "model/chat")
    if value is None:
        del model[field]
    else:
        model[field] = value
    (finding,) = results(run(hardened), rule_id)
    assert finding.status is expected


def test_deployment_rules_judge_a_model_that_no_agent_uses(hardened: dict[str, Any]) -> None:
    hardened["edges"] = [edge for edge in hardened["edges"] if edge["kind"] != "uses_model"]
    found = {(item.rule_id, item.resource_id) for item in run(hardened).findings}
    assert {(rule_id, "model/chat") for rule_id in DEPLOYMENT_RULES} <= found


def test_each_deployment_fix_resolves_its_failure(hardened: dict[str, Any]) -> None:
    for field, failing in DEPLOYMENT_RULES.values():
        node(hardened, "model/chat")[field] = failing
    failures = run(hardened).with_status(Status.FAIL)
    assert {item.rule_id for item in failures} == set(DEPLOYMENT_RULES)
    for failure in failures:
        (fix,) = failure.fixes
        changed = copy.deepcopy(hardened)
        apply(changed, fix)
        still_failing = {item.fingerprint for item in run(changed).with_status(Status.FAIL)}
        assert still_failing == {item.fingerprint for item in failures} - {failure.fingerprint}


def test_each_break_point_resolves_exactly_what_it_claims(vulnerable: dict[str, Any]) -> None:
    before = run(vulnerable)
    failed = {item.fingerprint for item in before.with_status(Status.FAIL)}
    assert before.break_points
    for item in before.break_points:
        changed = copy.deepcopy(vulnerable)
        apply(changed, item.fix)
        after = {finding.fingerprint for finding in run(changed).with_status(Status.FAIL)}
        assert after == failed - set(item.resolves), item.fix


def test_a_break_point_can_name_a_relationship(vulnerable: dict[str, Any]) -> None:
    (first, *_) = run(vulnerable).break_points
    assert (first.fix.source, first.fix.node_id) == (
        "agent/credit-assistant",
        "tool/update-credit-terms",
    )
    assert first.target == "Credit assistant → Update credit terms"


def test_most_effective_change_comes_first(vulnerable: dict[str, Any]) -> None:
    report = run(vulnerable)
    assert [(item.target, len(item.resolves)) for item in report.break_points[:3]] == [
        ("Credit assistant → Update credit terms", 3),
        ("Credit assistant → Send email", 3),
        ("Email recipients", 2),
    ]


def test_hardened_example_needs_no_changes(hardened: dict[str, Any]) -> None:
    assert run(hardened).break_points == ()


# Tools that another party controls

OUTSIDE_TOOL = "tool/market-data"


def add_outside_tool(
    data: dict[str, Any],
    origin: str | None,
    agents: tuple[str, ...] = ("agent/credit-assistant",),
) -> None:
    """Add a tool that reads market data, and trust every external input.

    The tool is then the only untrusted source. An origin left out is not stated.
    """
    for item in data["nodes"]:
        if item["kind"] == "external_input":
            item["trust"] = "trusted"
    data["nodes"].append(
        {
            "kind": "tool",
            "id": OUTSIDE_TOOL,
            "name": "Market data",
            "provenance": "declared",
            "effect": "read",
            **({"origin": origin} if origin else {}),
        }
    )
    for agent in agents:
        data["edges"].append(
            {
                "source": agent,
                "target": OUTSIDE_TOOL,
                "kind": "can_invoke",
                "provenance": "observed",
                "approval": "none",
            }
        )


def from_outside_tool(report: Report, rule_id: str) -> list[Finding]:
    return [item for item in results(report, rule_id) if item.path[0].node_id == OUTSIDE_TOOL]


@pytest.mark.parametrize(
    ("origin", "expected", "words"),
    [
        ("third_party", [Status.FAIL], "'Market data' (a third-party tool)"),
        ("users", [Status.FAIL], "'Market data' (a tool that users write)"),
        (None, [Status.UNKNOWN], "but who controls it is not known"),
        ("application", [], ""),
        ("platform", [], ""),
    ],
)
def test_a_tool_that_another_party_controls_drives_writes(
    vulnerable: dict[str, Any], origin: str | None, expected: list[Status], words: str
) -> None:
    add_outside_tool(vulnerable, origin)
    findings = from_outside_tool(run(vulnerable), PATH_RULE)
    assert [item.status for item in findings] == expected
    assert all(words in item.message for item in findings)
    if findings:
        assert [step.node_id for step in findings[0].path] == [
            OUTSIDE_TOOL,
            "agent/credit-assistant",
            "tool/update-credit-terms",
            "system/credit-api",
        ]
        assert findings[0].path[1].link_provenance is Provenance.OBSERVED
    assert all(item.path[0].node_id == OUTSIDE_TOOL for item in results(run(vulnerable), PATH_RULE))


@pytest.mark.parametrize("origin", ["third_party", "users", None])
def test_approval_resolves_a_path_from_a_tool(
    vulnerable: dict[str, Any], origin: str | None
) -> None:
    add_outside_tool(vulnerable, origin)
    call(vulnerable, "agent/credit-assistant", "tool/update-credit-terms")["approval"] = "human"
    assert [item.status for item in from_outside_tool(run(vulnerable), PATH_RULE)] == [Status.PASS]


@pytest.mark.parametrize(
    ("origin", "expected", "words"),
    [
        ("third_party", [Status.FAIL], "'Market data' (a third-party tool) can influence what"),
        ("users", [Status.FAIL], "'Market data' (a tool that users write)"),
        (None, [Status.UNKNOWN], "Not known: who controls the tool."),
        ("application", [], ""),
        ("platform", [], ""),
    ],
)
def test_a_tool_that_another_party_controls_drives_sending(
    hardened: dict[str, Any], origin: str | None, expected: list[Status], words: str
) -> None:
    weaken_sending(hardened)
    add_outside_tool(hardened, origin)
    findings = from_outside_tool(run(hardened), SEND_RULE)
    assert [item.status for item in findings] == expected
    assert all(words in item.message for item in findings)
    call(hardened, "agent/credit-assistant", "tool/send-email")["approval"] = "human"
    passed = from_outside_tool(run(hardened), SEND_RULE)
    assert [item.status for item in passed] == [Status.PASS] * len(expected)


def test_agents_that_share_a_tool_from_another_party_are_reported_apart(
    vulnerable: dict[str, Any],
) -> None:
    add_outside_tool(vulnerable, "third_party", ("agent/report-assistant",))
    # The report assistant cannot write, and the shared tool does not carry influence to the
    # credit assistant.
    assert from_outside_tool(run(vulnerable), PATH_RULE) == []

    vulnerable["edges"].append(
        {
            "source": "agent/credit-assistant",
            "target": OUTSIDE_TOOL,
            "kind": "can_invoke",
            "provenance": "declared",
            "approval": "none",
        }
    )
    vulnerable["edges"].append(
        {
            "source": "agent/report-assistant",
            "target": "tool/update-credit-terms",
            "kind": "can_invoke",
            "provenance": "declared",
            "approval": "human",
        }
    )
    findings = from_outside_tool(run(vulnerable), PATH_RULE)
    by_agent = {item.path[1].node_id: item.status for item in findings}
    assert by_agent == {
        "agent/credit-assistant": Status.FAIL,
        "agent/report-assistant": Status.PASS,
    }
    assert all(len(item.path) == 4 for item in findings)


def test_a_tool_is_not_the_source_of_its_own_write(vulnerable: dict[str, Any]) -> None:
    add_outside_tool(vulnerable, "third_party")
    vulnerable["edges"].append(
        {
            "source": OUTSIDE_TOOL,
            "target": "system/credit-api",
            "kind": "writes",
            "provenance": "declared",
        }
    )
    tools = {item.path[-2].node_id for item in from_outside_tool(run(vulnerable), PATH_RULE)}
    assert tools == {"tool/update-credit-terms"}


def test_tools_of_the_example_are_not_sources(vulnerable: dict[str, Any]) -> None:
    sources = {item.path[0].node_id for item in results(run(vulnerable), PATH_RULE)}
    assert sources == {"input/customer-email", "input/customer-documents"}


def test_tool_without_stated_caller_authentication_is_not_reported(
    vulnerable: dict[str, Any],
) -> None:
    """A tool run inside an agent has no caller of its own: no value and no gap give no outcome."""
    assert results(run(vulnerable), "tool_without_caller_authentication") == []
