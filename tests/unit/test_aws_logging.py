"""The selector and model logging rules of docs/specs/aws-logging.md, on plain responses."""

from typing import Any

import pytest

from wardscape.collectors.aws_logging import (
    Coverage,
    DataEvents,
    alias_events,
    alias_prefix,
    model_logging,
    runtime_events,
    selector_coverage,
)

AGENT_ARN = "arn:aws:bedrock:eu-central-1:123456789012:agent/Helper"
PREFIX = "arn:aws:bedrock:eu-central-1:123456789012:agent-alias/Helper/"
BASE: list[dict[str, Any]] = [
    {"Field": "eventCategory", "Equals": ["Data"]},
    {"Field": "resources.type", "Equals": ["AWS::Bedrock::AgentAlias"]},
]


def known(events: DataEvents | None) -> DataEvents:
    assert events is not None
    return events


AGENT = known(alias_events(AGENT_ARN))


def advanced(*fields: dict[str, Any], base: list[dict[str, Any]] = BASE) -> dict[str, Any]:
    return {"AdvancedEventSelectors": [{"FieldSelectors": [*base, *fields]}]}


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (advanced(), Coverage.COVERED),
        (advanced({"Field": "resources.ARN", "StartsWith": [PREFIX]}), Coverage.COVERED),
        (
            advanced({"Field": "resources.ARN", "StartsWith": ["arn:aws:bedrock:"]}),
            Coverage.COVERED,
        ),
        (advanced({"Field": "resources.ARN", "StartsWith": [PREFIX + "A"]}), Coverage.UNKNOWN),
        (
            advanced({"Field": "resources.ARN", "StartsWith": [PREFIX.replace("Helper", "X")]}),
            Coverage.NONE,
        ),
        (advanced({"Field": "resources.ARN", "Equals": [PREFIX + "A"]}), Coverage.UNKNOWN),
        (advanced({"Field": "eventName", "Equals": ["InvokeAgent"]}), Coverage.COVERED),
        (advanced({"Field": "eventName", "Equals": ["Other"]}), Coverage.NONE),
        (advanced({"Field": "readOnly", "Equals": ["true"]}), Coverage.UNKNOWN),
        (advanced({"Field": "userIdentity.arn", "StartsWith": ["arn"]}), Coverage.UNKNOWN),
        (
            advanced(base=[{"Field": "eventCategory", "Equals": ["Data"]}]),
            Coverage.UNKNOWN,
        ),
        (
            advanced(base=[{"Field": "eventCategory", "Equals": ["Management"]}]),
            Coverage.NONE,
        ),
        (
            advanced(base=[{"Field": "eventCategory", "NotEquals": ["Management"]}]),
            Coverage.UNKNOWN,
        ),
        ({"AdvancedEventSelectors": [{"FieldSelectors": ["x"]}]}, Coverage.UNKNOWN),
        (
            {"AdvancedEventSelectors": [{"FieldSelectors": [{"Equals": ["Data"]}]}]},
            Coverage.UNKNOWN,
        ),
        ({"AdvancedEventSelectors": [dict[str, Any]()]}, Coverage.UNKNOWN),
        ({"AdvancedEventSelectors": []}, Coverage.NONE),
        ({"EventSelectors": [{"ReadWriteType": "All"}]}, Coverage.NONE),
        ({}, Coverage.UNKNOWN),
    ],
)
def test_selector_coverage_of_one_agent(response: dict[str, Any], expected: Coverage) -> None:
    assert selector_coverage(response, AGENT) is expected


def test_one_covering_selector_outweighs_the_others() -> None:
    covering = {"FieldSelectors": BASE}
    unclear = {"FieldSelectors": [*BASE, {"Field": "readOnly", "Equals": ["true"]}]}
    assert selector_coverage({"AdvancedEventSelectors": [unclear, covering]}, AGENT) is (
        Coverage.COVERED
    )


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        ({}, False),
        ({"loggingConfig": {"textDataDeliveryEnabled": True}}, False),
        (
            {"loggingConfig": {"s3Config": {"bucketName": "b"}, "textDataDeliveryEnabled": True}},
            True,
        ),
        (
            {"loggingConfig": {"s3Config": {"bucketName": "b"}, "textDataDeliveryEnabled": False}},
            False,
        ),
        ({"loggingConfig": {"s3Config": {"bucketName": "b"}}}, None),
        ({"loggingConfig": "on"}, None),
    ],
)
def test_model_logging_needs_a_destination_and_text_delivery(
    response: dict[str, Any], expected: bool | None
) -> None:
    result = model_logging(response)
    assert result is expected if expected is not None else result is None


def test_alias_prefix_comes_from_the_agent_arn() -> None:
    assert alias_prefix(AGENT_ARN) == PREFIX
    assert alias_prefix(None) is None
    assert alias_prefix("arn:aws:bedrock:eu-central-1:123456789012:other/Helper") is None


# AgentCore runtimes: the section "AgentCore runtimes" of docs/specs/aws-logging.md.

RUNTIME_ARN = "arn:aws:bedrock-agentcore:eu-central-1:123456789012:runtime/support_agent-AbC123"
RUNTIME = known(runtime_events(RUNTIME_ARN))
RUNTIME_BASE: list[dict[str, Any]] = [
    {"Field": "eventCategory", "Equals": ["Data"]},
    {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Runtime"]},
]
INVOCATIONS = [
    "InvokeAgentRuntime",
    "InvokeAgentRuntimeCommand",
    "InvokeAgentRuntimeCommandShell",
    "InvokeAgentRuntimeProxy",
]


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (advanced(base=RUNTIME_BASE), Coverage.COVERED),
        (
            advanced({"Field": "resources.ARN", "StartsWith": [RUNTIME_ARN]}, base=RUNTIME_BASE),
            Coverage.COVERED,
        ),
        (
            advanced(
                {"Field": "resources.ARN", "StartsWith": [RUNTIME_ARN.split("support")[0]]},
                base=RUNTIME_BASE,
            ),
            Coverage.COVERED,
        ),
        (
            advanced(
                {"Field": "resources.ARN", "StartsWith": [RUNTIME_ARN + "/runtime-endpoint/"]},
                base=RUNTIME_BASE,
            ),
            Coverage.UNKNOWN,
        ),
        (
            advanced(
                {
                    "Field": "resources.ARN",
                    "StartsWith": [RUNTIME_ARN.replace("support_agent", "billing")],
                },
                base=RUNTIME_BASE,
            ),
            Coverage.NONE,
        ),
        (
            advanced({"Field": "eventName", "Equals": ["InvokeAgentRuntime"]}, base=RUNTIME_BASE),
            Coverage.UNKNOWN,
        ),
        (
            advanced({"Field": "eventName", "Equals": INVOCATIONS}, base=RUNTIME_BASE),
            Coverage.UNKNOWN,
        ),
        (
            advanced({"Field": "eventName", "Equals": ["GetAgentCard"]}, base=RUNTIME_BASE),
            Coverage.NONE,
        ),
        (
            advanced(
                base=[
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {
                        "Field": "resources.type",
                        "Equals": ["AWS::BedrockAgentCore::RuntimeEndpoint"],
                    },
                ]
            ),
            Coverage.UNKNOWN,
        ),
        (
            advanced(
                base=[
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Gateway"]},
                ]
            ),
            Coverage.NONE,
        ),
        (advanced(), Coverage.NONE),
    ],
)
def test_selector_coverage_of_one_runtime(response: dict[str, Any], expected: Coverage) -> None:
    assert selector_coverage(response, RUNTIME) is expected


def test_a_runtime_selector_does_not_cover_an_agent() -> None:
    assert selector_coverage(advanced(base=RUNTIME_BASE), AGENT) is Coverage.NONE


def test_runtime_events_need_a_runtime_arn() -> None:
    assert RUNTIME.arn_prefix == RUNTIME_ARN
    assert runtime_events(None) is None
    assert runtime_events(AGENT_ARN) is None
