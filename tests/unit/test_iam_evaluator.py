"""The evaluator that turns IAM policy statements into access on the resources of a snapshot.

Source of the intent: docs/specs/iam-policies.md. The documents in ``policies/`` are written by hand
in the shape of the AWS managed policies (read-only, full access, administrator), with scoped and
conditional statements. The other policies are inline policies as teams write them for Bedrock
agents.
"""

import json
import time
from pathlib import Path
from typing import Any

import pytest

from wardscape.collectors.iam import (
    Evaluation,
    Reason,
    Target,
    TargetKind,
    Unresolved,
    evaluate,
    parse_document,
    parse_function_policy,
    role_statements,
)
from wardscape.model.nodes import AccessLevel

POLICIES = Path(__file__).parent / "policies"
KB = "arn:aws:bedrock:eu-central-1:123456789012:knowledge-base/KBID123456"
MODEL = "arn:aws:bedrock:eu-central-1::foundation-model/anthropic.claude-3-sonnet"
BUCKET = "arn:aws:s3:::contract-documents"
TARGETS = (
    Target("index/kb", TargetKind.KNOWLEDGE_BASE, KB),
    Target("model/m", TargetKind.MODEL, MODEL),
    Target("store/b", TargetKind.BUCKET, BUCKET),
)
READ, WRITE, ADMIN = AccessLevel.READ, AccessLevel.WRITE, AccessLevel.ADMIN


def managed(name: str) -> dict[str, Any]:
    return json.loads((POLICIES / f"{name}.json").read_text())


def run(document: dict[str, Any], targets: tuple[Target, ...] = TARGETS) -> Evaluation:
    statements = parse_document(document)
    assert statements is not None
    return evaluate(statements, targets)


def access(result: Evaluation) -> dict[str, AccessLevel | None]:
    return {grant.node_id: grant.access for grant in result.grants}


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions: str | list[str], resources: str | list[str], **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **more}


def deny(actions: str | list[str], resources: str | list[str], **more: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": actions, "Resource": resources, **more}


# The policy of a knowledge-base agent that only reads, as a team would write it.
LEAST = policy(
    allow("bedrock:InvokeModel", MODEL),
    allow("bedrock:Retrieve", KB),
    allow(["s3:GetObject", "s3:ListBucket"], [BUCKET, BUCKET + "/*"]),
)


# Policies in the shape of the AWS managed ones


@pytest.mark.parametrize(
    ("name", "expected", "reasons"),
    [
        (
            "s3-read-only",
            {"store/b": READ},
            [Reason.BEYOND],
        ),
        (
            "s3-full",
            {"store/b": ADMIN},
            [Reason.BEYOND],
        ),
        (
            "bedrock-read-only",
            {"index/kb": READ, "model/m": READ},
            [Reason.BEYOND],
        ),
        (
            "bedrock-full",
            {"index/kb": ADMIN, "model/m": ADMIN},
            [Reason.BEYOND],
        ),
        (
            "administrator",
            {"index/kb": ADMIN, "model/m": ADMIN, "store/b": ADMIN},
            [Reason.BEYOND],
        ),
        ("lambda-logs", {}, []),
    ],
)
def test_policies_in_the_shape_of_managed_ones(
    name: str, expected: dict[str, AccessLevel], reasons: list[Reason]
) -> None:
    """Spec 3 and 4: levels follow the table; a wildcard resource reaches beyond the snapshot."""
    result = run(managed(name))
    assert access(result) == expected
    assert list(result.reasons) == reasons


def test_read_only_policy_reads_but_never_writes() -> None:
    """Spec 3: Get*, List* and Describe* stay read; they never grant write on the bucket."""
    result = run(managed("s3-read-only"))
    assert access(result)["store/b"] is READ


# Inline policies


def test_least_privilege_policy_gives_exact_levels_and_no_reason() -> None:
    """Spec 4: statements on the targets themselves are decided, with nothing left open."""
    result = run(LEAST)
    assert access(result) == {"index/kb": READ, "model/m": READ, "store/b": READ}
    assert result.reasons == ()


def test_object_write_is_write() -> None:
    result = run(policy(allow(["s3:GetObject", "s3:PutObject"], BUCKET + "/*")))
    assert access(result) == {"store/b": WRITE}
    assert result.reasons == ()


def test_service_wildcard_on_a_named_resource_is_admin() -> None:
    """Spec 3: `<service>:*` includes actions that change who may access."""
    result = run(policy(allow("bedrock:*", KB)))
    assert access(result) == {"index/kb": ADMIN}


def test_policy_for_other_resources_grants_nothing() -> None:
    other = "arn:aws:s3:::someone-elses-bucket"
    result = run(policy(allow("s3:*", [other, other + "/report.csv"])))
    assert access(result) == {}
    assert result.reasons == ()


def test_wildcard_over_a_bucket_outside_the_snapshot_is_beyond() -> None:
    result = run(policy(allow("s3:*", "arn:aws:s3:::someone-elses-bucket/*")))
    assert access(result) == {}
    assert Reason.BEYOND in result.reasons


def test_actions_of_other_services_are_not_evaluated() -> None:
    result = run(policy(allow("dynamodb:*", "*")))
    assert access(result) == {}
    assert result.reasons == ()


def test_action_names_ignore_case() -> None:
    result = run(policy(allow("BEDROCK:retrieve", KB)))
    assert access(result) == {"index/kb": READ}


def test_a_pattern_for_some_objects_still_grants_access_to_the_bucket() -> None:
    result = run(policy(allow("s3:GetObject", BUCKET + "/reports/*")))
    assert access(result) == {"store/b": READ}


# Constructs that are never certain


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        (
            allow("s3:GetObject", BUCKET + "/*", Condition={"IpAddress": {"aws:SourceIp": "x"}}),
            Reason.CONDITION,
        ),
        (
            {"Effect": "Allow", "NotAction": "iam:*", "Resource": BUCKET + "/*"},
            Reason.NOT_ELEMENT,
        ),
        (
            {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::other/*"},
            Reason.NOT_ELEMENT,
        ),
    ],
)
def test_construct_that_may_grant_access_is_possible_never_certain(
    statement: dict[str, Any], reason: Reason
) -> None:
    """Source: the goal says NotAction, NotResource and conditions never turn into a pass."""
    result = run(policy(statement))
    assert access(result)["store/b"] is None
    assert reason in result.reasons


@pytest.mark.parametrize(
    "statement",
    [
        deny("s3:GetObject", BUCKET + "/secret/*"),
        deny("s3:GetObject", BUCKET + "/*", Condition={"Bool": {"aws:SecureTransport": "false"}}),
        {"Effect": "Deny", "NotAction": "s3:PutObject", "Resource": BUCKET + "/*"},
        {"Effect": "Deny", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::other/*"},
    ],
)
def test_deny_that_may_apply_makes_the_level_unknown_not_certain(
    statement: dict[str, Any],
) -> None:
    """Source: the goal says a deny never yields a pass. An unsure deny removes certainty only."""
    result = run(policy(allow("s3:GetObject", BUCKET + "/*"), statement))
    assert access(result)["store/b"] is None
    assert Reason.DENY in result.reasons


def test_deny_that_covers_the_target_removes_the_access() -> None:
    result = run(policy(allow("s3:*", "*"), deny("s3:*", [BUCKET, BUCKET + "/*"])))
    assert "store/b" not in access(result)


def test_deny_of_one_action_leaves_the_others_certain() -> None:
    result = run(
        policy(
            allow(["s3:GetObject", "s3:PutObject"], BUCKET + "/*"),
            deny("s3:PutObject", BUCKET + "/*"),
        )
    )
    assert access(result) == {"store/b": READ}
    assert result.reasons == ()


def test_wildcard_resource_keeps_the_grant_and_adds_a_reason() -> None:
    result = run(policy(allow("bedrock:InvokeModel", "*")))
    assert access(result)["model/m"] is READ
    assert Reason.BEYOND in result.reasons


def test_wildcard_that_stays_inside_the_bucket_is_not_beyond() -> None:
    result = run(policy(allow("s3:GetObject", BUCKET + "/*")))
    assert Reason.BEYOND not in result.reasons


def test_wildcard_that_also_matches_other_buckets_is_beyond() -> None:
    result = run(policy(allow("s3:GetObject", "arn:aws:s3:::contract-*/*")))
    assert Reason.BEYOND in result.reasons


def test_unclassified_action_is_possible_admin() -> None:
    result = run(policy(allow("s3:PutBucketCORS", BUCKET)))
    assert access(result)["store/b"] is None
    assert Reason.UNCLASSIFIED in result.reasons


def test_wildcard_that_may_match_unknown_actions_is_not_certain() -> None:
    result = run(policy(allow("s3:Restore*", BUCKET + "/*")))
    assert access(result)["store/b"] is None
    assert Reason.UNCLASSIFIED in result.reasons


def test_unresolved_value_is_possible_for_every_target() -> None:
    document = policy(allow(["bedrock:Retrieve"], [Unresolved()]))  # type: ignore[list-item]
    result = run(document)
    assert {grant.access for grant in result.grants} == {None}
    assert Reason.UNRESOLVED in result.reasons


def test_unresolved_deny_removes_certainty_of_every_grant() -> None:
    document = policy(allow("bedrock:Retrieve", KB), deny("bedrock:*", [Unresolved()]))  # type: ignore[list-item]
    result = run(document)
    assert access(result)["index/kb"] is None


@pytest.mark.parametrize(
    "construct",
    [
        {"Condition": {"StringEquals": {"aws:RequestedRegion": "eu-central-1"}}},
        {"NotAction": "iam:*"},
        {"NotResource": "arn:aws:s3:::other/*"},
    ],
)
def test_no_construct_turns_a_decided_policy_into_a_certain_one(construct: dict[str, Any]) -> None:
    """Whatever is added to the least-privilege policy, the result is no longer decided.

    The result is decided only if every grant has a level and no reason is given.
    """
    # It adds write access, which the least-privilege policy does not grant.
    statement = {"Effect": "Allow", "Action": "s3:PutObject", "Resource": BUCKET + "/*"}
    if "NotAction" in construct:
        del statement["Action"]
    if "NotResource" in construct:
        del statement["Resource"]
    statement.update(construct)
    result = run(policy(*LEAST["Statement"], statement))
    decided = result.reasons == () and all(grant.access is not None for grant in result.grants)
    assert not decided


# Open environment of templates


def open_target(node: str, kind: TargetKind, arn: str) -> Target:
    return Target(node, kind, arn, open_environment=True)


TEMPLATE_KB = open_target(
    "index/kb",
    TargetKind.KNOWLEDGE_BASE,
    "arn:${Partition}:bedrock:${Region}:${AccountId}:knowledge-base/${Index}",
)


def test_template_placeholders_match_the_same_placeholders() -> None:
    result = run(policy(allow("bedrock:Retrieve", TEMPLATE_KB.arn)), (TEMPLATE_KB,))
    assert access(result) == {"index/kb": READ}
    assert result.reasons == ()


def test_literal_region_where_a_template_leaves_it_open_is_possible_only() -> None:
    literal = "arn:aws:bedrock:eu-central-1:123456789012:knowledge-base/*"
    result = run(policy(allow("bedrock:Retrieve", literal)), (TEMPLATE_KB,))
    assert access(result) == {"index/kb": None}
    assert Reason.ENVIRONMENT in result.reasons


def test_literal_arn_of_another_resource_does_not_match_a_template_target() -> None:
    literal = "arn:aws:bedrock:eu-central-1:123456789012:knowledge-base/OTHER"
    result = run(policy(allow("bedrock:Retrieve", literal)), (TEMPLATE_KB,))
    assert access(result) == {}


TEMPLATE_BUCKET = open_target("store/b", TargetKind.BUCKET, "arn:${Partition}:s3:::contracts")


def test_literal_bucket_arn_in_a_template_names_only_the_partition_as_open() -> None:
    """Source: review of the IAM reading; the reasons shown to people must be true."""
    result = run(policy(allow("s3:GetObject", "arn:aws:s3:::contracts/*")), (TEMPLATE_BUCKET,))
    assert access(result) == {"store/b": None}
    assert result.reasons == (Reason.ENVIRONMENT,)
    assert "partition" in Reason.ENVIRONMENT.value


def test_object_pattern_of_one_template_bucket_reaches_no_other_bucket() -> None:
    """Source: two buckets of one template; the open partition must not hide their names."""
    other = open_target("store/o", TargetKind.BUCKET, "arn:${Partition}:s3:::other-documents")
    pattern = "arn:${Partition}:s3:::contracts/*"
    for statement in (allow("s3:GetObject", pattern), allow("s3:GetObject", _literal(pattern))):
        result = run(policy(statement), (TEMPLATE_BUCKET, other))
        assert "store/o" not in access(result)


def _literal(arn: str) -> str:
    return arn.replace("${Partition}", "aws")


# Lambda functions (the targets are the tools a function runs)

FUNCTION = "arn:aws:lambda:eu-central-1:123456789012:function:contract-lookup"
TOOL = Target("tool/t", TargetKind.FUNCTION, FUNCTION)
WITH_TOOL = (*TARGETS, TOOL)


@pytest.mark.parametrize(
    ("actions", "level"),
    [
        ("lambda:InvokeFunction", READ),
        (["lambda:GetFunction", "lambda:ListVersionsByFunction"], READ),
        (["lambda:InvokeFunction", "lambda:UpdateFunctionCode"], WRITE),
        ("lambda:UpdateFunctionConfiguration", WRITE),
        ("lambda:PublishVersion", WRITE),
        ("lambda:AddPermission", ADMIN),
        ("lambda:CreateFunctionUrlConfig", ADMIN),
        ("lambda:*", ADMIN),
        ("lambda:Get*", READ),
    ],
)
def test_actions_on_a_function_have_the_level_of_the_table(
    actions: str | list[str], level: AccessLevel
) -> None:
    """Spec 3: invoking or reading a function is read, changing it write, its access admin."""
    result = run(policy(allow(actions, FUNCTION)), WITH_TOOL)
    assert access(result) == {"tool/t": level}
    assert result.reasons == ()


def test_function_actions_reach_no_other_target_and_others_reach_no_function() -> None:
    result = run(policy(allow("lambda:*", [KB, MODEL, BUCKET]), allow("bedrock:*", FUNCTION)))
    assert access(result) == {}


@pytest.mark.parametrize(
    "resource",
    [FUNCTION, FUNCTION + ":prod", FUNCTION + ":*"],
)
def test_a_version_alias_or_the_function_alone_still_grants_access(resource: str) -> None:
    """Spec 4: Lambda matches the function and its qualified ARNs apart; either is access."""
    result = run(policy(allow("lambda:InvokeFunction", resource)), (TOOL,))
    assert access(result) == {"tool/t": READ}
    assert result.reasons == ()


@pytest.mark.parametrize("resource", [FUNCTION + "*", "arn:aws:lambda:*:*:function:*", "*"])
def test_wildcard_that_also_matches_other_functions_is_beyond(resource: str) -> None:
    result = run(policy(allow("lambda:InvokeFunction", resource)), (TOOL,))
    assert access(result) == {"tool/t": READ}
    assert result.reasons == (Reason.BEYOND,)


@pytest.mark.parametrize("denied", [FUNCTION, FUNCTION + ":*", FUNCTION + ":prod"])
def test_deny_of_only_one_form_of_a_function_removes_certainty(denied: str) -> None:
    """Spec 4: a deny that leaves the function or some of its versions open is partial."""
    granted = [FUNCTION, FUNCTION + ":*"]
    result = run(
        policy(allow("lambda:UpdateFunctionCode", granted), deny("lambda:*", denied)), (TOOL,)
    )
    assert access(result) == {"tool/t": None}
    assert result.reasons == (Reason.DENY,)


def test_deny_of_every_form_of_a_function_removes_the_access() -> None:
    result = run(
        policy(
            allow("lambda:UpdateFunctionCode", [FUNCTION, FUNCTION + ":*"]),
            deny("lambda:*", FUNCTION + "*"),
        ),
        (TOOL,),
    )
    assert access(result) == {}


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        (
            allow(
                "lambda:InvokeFunction", FUNCTION, Condition={"Bool": {"aws:ViaAWSService": "1"}}
            ),
            Reason.CONDITION,
        ),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": FUNCTION}, Reason.NOT_ELEMENT),
        (allow("lambda:CreateEventSourceMapping", FUNCTION), Reason.UNCLASSIFIED),
    ],
)
def test_function_access_that_is_not_certain_is_unknown(
    statement: dict[str, Any], reason: Reason
) -> None:
    result = run(policy(statement), (TOOL,))
    assert access(result) == {"tool/t": None}
    assert reason in result.reasons


def test_reads_of_other_lambda_resources_reach_no_function() -> None:
    result = run(policy(allow(["lambda:GetLayerVersion", "lambda:ListFunctions"], "*")), (TOOL,))
    assert access(result) == {}
    assert result.reasons == ()


@pytest.mark.parametrize(
    ("name", "expected"),
    [("administrator", ADMIN), ("lambda-logs", None), ("bedrock-full", None)],
)
def test_policies_in_the_shape_of_managed_ones_on_a_function(
    name: str, expected: AccessLevel | None
) -> None:
    result = run(managed(name), WITH_TOOL)
    assert access(result).get("tool/t") is expected


TEMPLATE_TOOL = open_target(
    "tool/t",
    TargetKind.FUNCTION,
    "arn:${Partition}:lambda:${Region}:${AccountId}:function:${Lookup}",
)


def test_function_placeholders_of_a_template_match_the_same_placeholders() -> None:
    result = run(policy(allow("lambda:InvokeFunction", TEMPLATE_TOOL.arn)), (TEMPLATE_TOOL,))
    assert access(result) == {"tool/t": READ}
    assert result.reasons == ()


def test_literal_region_of_a_template_function_is_possible_only() -> None:
    literal = "arn:aws:lambda:eu-central-1:123456789012:function:${Lookup}"
    result = run(policy(allow("lambda:InvokeFunction", literal)), (TEMPLATE_TOOL,))
    assert access(result) == {"tool/t": None}
    assert result.reasons == (Reason.ENVIRONMENT,)


def test_pattern_of_one_template_function_reaches_no_other_function() -> None:
    """Source: two Lambda tools of one template; a qualifier holds no colon."""
    other = open_target(
        "tool/o", TargetKind.FUNCTION, "arn:${Partition}:lambda:${Region}:${AccountId}:function:x"
    )
    for resource in (
        TEMPLATE_TOOL.arn,
        TEMPLATE_TOOL.arn + ":*",
        "arn:aws:lambda:eu-central-1:123456789012:function:${Lookup}",
        "arn:aws:lambda:*:123456789012:function:${Lookup}",
    ):
        result = run(policy(allow("lambda:InvokeFunction", resource)), (TEMPLATE_TOOL, other))
        assert "tool/o" not in access(result)
        assert "tool/t" in access(result)


@pytest.mark.parametrize(
    "resource",
    ["arn:aws:lambda:*:123456789012:function:other", "arn:aws:lambda:eu-*:*:function:other:*"],
)
def test_wildcard_before_the_name_of_another_function_does_not_reach_this_one(
    resource: str,
) -> None:
    result = run(policy(allow("lambda:InvokeFunction", resource)), WITH_TOOL)
    assert access(result) == {}


# Policy variables


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:bedrock:eu-central-1:123456789012:knowledge-base/${aws:PrincipalTag/kb}",
        "arn:aws:bedrock:*:*:knowledge-base/${aws:username}",
    ],
)
def test_policy_variable_in_a_resource_is_possible_never_certain(resource: str) -> None:
    """Source: AGENTS.md, missing data gives unknown. A variable is filled in per request."""
    result = run(policy(allow("bedrock:Retrieve", resource)))
    assert access(result) == {"index/kb": None}
    assert Reason.UNRESOLVED in result.reasons


def test_template_placeholder_is_not_a_policy_variable() -> None:
    result = run(policy(allow("bedrock:Retrieve", TEMPLATE_KB.arn)), (TEMPLATE_KB,))
    assert access(result) == {"index/kb": READ}


# Documents


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        [],
        {"Statement": []},
        {"Statement": [{"Effect": "Maybe", "Action": "s3:*", "Resource": "*"}]},
        {"Statement": [{"Effect": ["Allow"], "Action": "s3:*", "Resource": "*"}]},
        {"Statement": [{"Effect": {"Allow": 1, "Deny": 2}, "Action": "s3:*", "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "NotAction": "x", "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Action": 3, "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": 1}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*"}]},
        {"Statement": ["Allow"]},
    ],
)
def test_document_with_an_unexpected_shape_is_not_read(document: object) -> None:
    assert parse_document(document) is None


def test_document_text_is_parsed() -> None:
    statements = parse_document(json.dumps(LEAST))
    assert statements is not None
    assert len(statements) == 3


def test_a_single_statement_object_is_accepted() -> None:
    statements = parse_document({"Statement": allow("s3:GetObject", "*")})
    assert statements is not None
    assert statements[0].allow


def test_documents_with_too_many_statements_are_not_read() -> None:
    document = policy(*[allow("s3:GetObject", "*")] * 201)
    assert parse_document(document) is None


def test_a_pattern_that_is_too_long_is_not_read() -> None:
    assert parse_document(policy(allow("s3:GetObject", "a" * 1025))) is None


def test_long_patterns_do_not_make_matching_slow() -> None:
    """A pattern with many wildcards is decided: it may match some object, so it is a grant."""
    pattern = "*a" * 400 + "b"
    result = run(policy(allow("s3:GetObject", pattern)))
    assert access(result) == {"store/b": READ}


def test_runs_of_stars_are_matched_as_fast_as_one_star() -> None:
    """Source: review of the IAM reading; a run of stars once cost a step per star and character."""

    def statements(stars: int) -> dict[str, Any]:
        star = "*" * stars
        return policy(
            allow(f"s3:{star}Object", f"{BUCKET}/{star}x"),
            allow(f"bedrock:{star}", star),
        )

    started = time.perf_counter()
    long = run(statements(900))
    assert time.perf_counter() - started < 2
    assert access(long) == access(run(statements(1)))
    assert long.reasons == run(statements(1)).reasons


# Function policies (spec section 9, ADR 0012). Source: the goal of reading the resource policies
# of Lambda functions, so a role that reaches the function of a tool can be decided.

ROLE = "arn:aws:iam::123456789012:role/service-role/lookup-role"
SESSION = "arn:aws:sts::123456789012:assumed-role/lookup-role/deploy"
TEMPLATE_ROLE = "arn:${Partition}:iam::${AccountId}:role/lookup-role"


def grant(
    principal: Any, actions: str | list[str] = "lambda:InvokeFunction", **more: Any
) -> dict[str, Any]:
    """A statement as Lambda stores it after AddPermission or PutResourcePolicy."""
    return {
        "Effect": "Allow",
        "Principal": principal,
        "Action": actions,
        "Resource": FUNCTION,
        **more,
    }


def of_role(
    *statements: dict[str, Any], role: str = ROLE, template: bool = False
) -> tuple[dict[str, AccessLevel | None], set[Reason]]:
    """The access that a function policy gives the role on the tool, and its reasons."""
    parsed = parse_function_policy(policy(*statements), FUNCTION)
    assert parsed is not None
    granted, reasons = role_statements(parsed, role, template)
    return access(evaluate(granted, (TOOL,))), reasons


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": ROLE},
        {"AWS": ["arn:aws:iam::123456789012:role/other", ROLE]},
        # IAM names are unique without regard to case, and a policy may leave out the path.
        {"AWS": "arn:aws:iam::123456789012:role/Lookup-Role"},
    ],
)
def test_grant_to_the_role_is_access_of_the_role(principal: Any) -> None:
    assert of_role(grant(principal)) == ({"tool/t": READ}, set())


def test_grant_to_the_role_to_change_the_code_is_write() -> None:
    changes = grant({"AWS": ROLE}, ["lambda:GetFunction", "lambda:UpdateFunctionCode"])
    assert of_role(changes) == ({"tool/t": WRITE}, set())


@pytest.mark.parametrize(
    "principal",
    [
        {"Service": "bedrock.amazonaws.com"},
        # An account delegates to the identity policies of its principals, which are read already.
        {"AWS": "123456789012"},
        {"AWS": "arn:aws:iam::123456789012:root"},
        {"AWS": "arn:aws:iam::123456789012:role/other"},
        {"AWS": "arn:aws:iam::999999999999:role/lookup-role"},
        {"AWS": "arn:aws:iam::123456789012:user/lookup-role"},
    ],
)
def test_grant_to_a_principal_that_is_not_the_role_adds_nothing(principal: Any) -> None:
    assert of_role(grant(principal)) == ({}, set())


@pytest.mark.parametrize(
    "statement",
    [
        grant("*"),
        grant({"AWS": "*"}),
        {
            "Effect": "Allow",
            "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:role/other"},
            "Action": "lambda:InvokeFunction",
            "Resource": FUNCTION,
        },
    ],
)
def test_grant_to_every_principal_is_a_reason_and_no_access(statement: dict[str, Any]) -> None:
    """Source: AGENTS.md, missing data gives unknown. The role is not singled out, so no excess."""
    assert of_role(statement) == ({}, {Reason.EVERYONE})


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": SESSION},
        # The unique ID that a policy shows once the role it named is deleted.
        {"AWS": "AROAEXAMPLEID1234567"},
        {"AWS": "arn:aws:iam::123456789012:role/lookup-*"},
        {"AWS": "arn:aws:lambda:eu-central-1:123456789012:function:other"},
    ],
)
def test_grant_to_a_principal_that_may_be_the_role_is_a_reason(principal: Any) -> None:
    assert of_role(grant(principal)) == ({}, {Reason.PRINCIPAL})


def test_grant_to_a_role_named_at_deployment_is_a_reason() -> None:
    parsed = parse_function_policy(policy(grant({"AWS": ROLE})), FUNCTION)
    assert parsed is not None
    assert role_statements(parsed, None) == ((), {Reason.PRINCIPAL})


NO_ACCESS: dict[str, AccessLevel | None] = {}


@pytest.mark.parametrize(
    ("principal", "reached", "reasons"),
    [
        ({"AWS": TEMPLATE_ROLE}, {"tool/t": READ}, set[Reason]()),
        # A literal account where the template leaves it open may be the account it deploys to.
        ({"AWS": ROLE}, NO_ACCESS, {Reason.PRINCIPAL}),
        ({"AWS": Unresolved()}, NO_ACCESS, {Reason.UNRESOLVED}),
    ],
)
def test_template_role_matches_its_placeholders_and_may_be_a_literal_one(
    principal: Any, reached: dict[str, AccessLevel | None], reasons: set[Reason]
) -> None:
    assert of_role(grant(principal), role=TEMPLATE_ROLE, template=True) == (reached, reasons)


def test_condition_on_a_grant_to_the_role_makes_it_possible_only() -> None:
    source = {"ArnLike": {"AWS:SourceArn": "arn:aws:bedrock:eu-central-1:123456789012:agent/*"}}
    assert of_role(grant({"AWS": ROLE}, Condition=source)) == ({"tool/t": None}, set())


@pytest.mark.parametrize(
    ("principal", "expected"),
    [
        # A function policy governs one form of the function; its versions and aliases have their
        # own. So a deny there leaves the access possible, as does a deny that may be the role's.
        ({"AWS": ROLE}, {"tool/t": None}),
        ("*", {"tool/t": None}),
        ({"AWS": SESSION}, {"tool/t": None}),
        # A deny for an account covers every principal of it, unlike an allow.
        ({"AWS": "123456789012"}, {"tool/t": None}),
        ({"AWS": "arn:aws:iam::999999999999:root"}, {"tool/t": READ}),
        ({"AWS": "arn:aws:iam::123456789012:role/other"}, {"tool/t": READ}),
    ],
)
def test_deny_in_a_function_policy_removes_the_certainty_of_the_access(
    principal: Any, expected: dict[str, AccessLevel | None]
) -> None:
    identity = parse_document(policy(allow("lambda:InvokeFunction", FUNCTION)))
    parsed = parse_function_policy(policy({**grant(principal), "Effect": "Deny"}), FUNCTION)
    assert identity is not None and parsed is not None
    denied, _ = role_statements(parsed, ROLE)
    assert access(evaluate(identity + denied, (TOOL,))) == expected


def test_statement_of_a_function_policy_governs_only_its_function() -> None:
    """A function policy belongs to one function, whatever Resource its statements name."""
    other = grant({"AWS": ROLE}, Resource="arn:aws:lambda:eu-central-1:123456789012:function:x")
    assert of_role(other) == ({"tool/t": READ}, set())


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        {"Statement": [{"Effect": "Allow", "Action": "lambda:*", "Resource": FUNCTION}]},
        {"Statement": [grant({"Unknown": "x"})]},
        {"Statement": [grant({})]},
        {"Statement": [{**grant("*"), "NotPrincipal": "*"}]},
        {"Statement": [grant({"AWS": 3})]},
        {"Statement": [grant("*", Condition="x")]},
        {"Statement": [grant("*")] * 201},
    ],
)
def test_function_policy_with_an_unexpected_shape_is_not_read(document: object) -> None:
    assert parse_function_policy(document, FUNCTION) is None
