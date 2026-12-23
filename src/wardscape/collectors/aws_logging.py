"""Decide from AWS logging configuration whether an agent's calls are logged.

These functions read plain dictionaries from the responses of Bedrock model invocation logging
and CloudTrail. They read configuration only; destinations, trail names and role ARNs are never
copied anywhere. The rules are in docs/specs/aws-logging.md.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, cast

AGENT_ALIAS = "AWS::Bedrock::AgentAlias"
AGENTCORE_RUNTIME = "AWS::BedrockAgentCore::Runtime"
# AWS does not document which events this type records, so a selector for it may record runtime
# invocations.
AGENTCORE_RUNTIME_ENDPOINT = "AWS::BedrockAgentCore::RuntimeEndpoint"
INVOKE_AGENT = "InvokeAgent"
# The gap field of a runtime whose invocations are logged and whose tool calls are not known; only
# the manifest merge settles it.
TOOL_CALL_LOGGING = "tool_call_logging"
AGENTCORE_GATEWAY = "AWS::BedrockAgentCore::Gateway"
# AWS lists InvokeGateway as the only data event of a gateway; each MCP request is one event.
INVOKE_GATEWAY = "InvokeGateway"
RUNTIME_INVOCATIONS = frozenset(
    {
        "InvokeAgentRuntime",
        "InvokeAgentRuntimeCommand",
        "InvokeAgentRuntimeCommandShell",
        "InvokeAgentRuntimeProxy",
    }
)


class Coverage(StrEnum):
    COVERED = "covered"
    NONE = "none"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DataEvents:
    """The CloudTrail data events that record every invocation of one agent, runtime or gateway."""

    resource_type: str
    # The ARN prefix that the resources of all its invocations share.
    arn_prefix: str
    invocations: frozenset[str]
    # False when AWS does not list every invocation event, so that a filter on the event name may
    # drop one even though it keeps all of these.
    complete: bool = True
    # Types whose selectors may record the invocations too, which makes them unknown, not none.
    related_types: frozenset[str] = frozenset()


def model_logging(response: dict[str, Any]) -> bool | None:
    """Whether model invocation logs carry the tool calls: True, False, or None if unclear."""
    config = response.get("loggingConfig")
    if not config:
        return False
    if not isinstance(config, dict):
        return None
    configuration = cast(dict[str, Any], config)
    if not (configuration.get("cloudWatchConfig") or configuration.get("s3Config")):
        return False
    text = configuration.get("textDataDeliveryEnabled")
    return text if isinstance(text, bool) else None


def selector_coverage(response: dict[str, Any], events: DataEvents) -> Coverage:
    """Whether the event selectors of a trail record every invocation that ``events`` describes.

    A condition that is not understood makes the answer unknown, because it may exclude the agent.
    """
    advanced = response.get("AdvancedEventSelectors")
    if advanced is None:
        # Basic selectors cannot select Bedrock agent aliases. A response with neither is unclear.
        return Coverage.NONE if response.get("EventSelectors") is not None else Coverage.UNKNOWN
    if not isinstance(advanced, list):
        return Coverage.UNKNOWN
    results = [
        _selector(cast(dict[str, Any], item), events)
        if isinstance(item, dict)
        else Coverage.UNKNOWN
        for item in cast(list[Any], advanced)
    ]
    return _any_of(results)


def _any_of(results: list[Coverage]) -> Coverage:
    if Coverage.COVERED in results:
        return Coverage.COVERED
    return Coverage.UNKNOWN if Coverage.UNKNOWN in results else Coverage.NONE


def _selector(selector: dict[str, Any], events: DataEvents) -> Coverage:
    """One advanced selector. Its conditions all apply, so one that excludes ends the search."""
    fields = selector.get("FieldSelectors")
    if not isinstance(fields, list):
        return Coverage.UNKNOWN
    seen: set[str] = set()
    results: list[Coverage] = []
    for item in cast(list[Any], fields):
        if not isinstance(item, dict):
            return Coverage.UNKNOWN
        condition = cast(dict[str, Any], item)
        name = condition.get("Field")
        if not isinstance(name, str):
            return Coverage.UNKNOWN
        seen.add(name)
        results.append(_condition(name, condition, events))
    if Coverage.NONE in results:
        return Coverage.NONE
    # Without a resource type the selector cannot be read as one for the agent.
    if "resources.type" not in seen:
        return Coverage.UNKNOWN
    return Coverage.UNKNOWN if Coverage.UNKNOWN in results else Coverage.COVERED


def _values(condition: dict[str, Any], operator: str) -> list[str] | None:
    value = condition.get(operator)
    if isinstance(value, list) and all(isinstance(item, str) for item in cast(list[Any], value)):
        return cast(list[str], value)
    return None


def _only(condition: dict[str, Any], operator: str) -> bool:
    return all(key in {"Field", operator} for key in condition)


def _condition(name: str, condition: dict[str, Any], events: DataEvents) -> Coverage:
    if name == "eventCategory":
        return _equals(condition, "Data")
    if name == "resources.type":
        return _resource_type(condition, events)
    if name == "eventName":
        return _event_name(condition, events)
    if name == "resources.ARN":
        return _arn(condition, events.arn_prefix)
    return Coverage.UNKNOWN


def _equals(condition: dict[str, Any], wanted: str) -> Coverage:
    values = _values(condition, "Equals")
    if values is None or not _only(condition, "Equals"):
        return Coverage.UNKNOWN
    return Coverage.COVERED if wanted in values else Coverage.NONE


def _resource_type(condition: dict[str, Any], events: DataEvents) -> Coverage:
    coverage = _equals(condition, events.resource_type)
    if coverage is Coverage.NONE and events.related_types & set(_values(condition, "Equals") or []):
        return Coverage.UNKNOWN
    return coverage


def _event_name(condition: dict[str, Any], events: DataEvents) -> Coverage:
    values = _values(condition, "Equals")
    if values is None or not _only(condition, "Equals"):
        return Coverage.UNKNOWN
    kept = events.invocations & set(values)
    if not kept:
        return Coverage.NONE
    return Coverage.COVERED if events.complete and kept == events.invocations else Coverage.UNKNOWN


def _arn(condition: dict[str, Any], prefix: str) -> Coverage:
    values = _values(condition, "StartsWith")
    if values is None or not _only(condition, "StartsWith"):
        return Coverage.UNKNOWN
    if any(prefix.startswith(value) for value in values):
        return Coverage.COVERED
    # A longer value matches only some resources of the agent, such as some aliases, so it may
    # exclude the others.
    if any(value.startswith(prefix) for value in values):
        return Coverage.UNKNOWN
    return Coverage.NONE


def alias_prefix(agent_arn: object) -> str | None:
    """The ARN prefix of all aliases of an agent, or None if the agent ARN has another shape."""
    if isinstance(agent_arn, str) and agent_arn.startswith("arn:") and ":agent/" in agent_arn:
        return agent_arn.replace(":agent/", ":agent-alias/", 1) + "/"
    return None


def alias_events(agent_arn: object) -> DataEvents | None:
    """The data events of every alias of a Bedrock agent, or None if its ARN has another shape."""
    prefix = alias_prefix(agent_arn)
    if prefix is None:
        return None
    return DataEvents(AGENT_ALIAS, prefix, frozenset({INVOKE_AGENT}))


def runtime_events(runtime_arn: object) -> DataEvents | None:
    """The data events of an AgentCore runtime, or None if its ARN has another shape.

    Invocation events name the runtime ARN itself, so it is the prefix.
    """
    if not (
        isinstance(runtime_arn, str)
        and runtime_arn.startswith("arn:")
        and ":runtime/" in runtime_arn
    ):
        return None
    return DataEvents(
        AGENTCORE_RUNTIME,
        runtime_arn,
        RUNTIME_INVOCATIONS,
        complete=False,
        related_types=frozenset({AGENTCORE_RUNTIME_ENDPOINT}),
    )


def gateway_events(gateway_arn: object) -> DataEvents | None:
    """The data events of an AgentCore gateway, or None if its ARN has another shape.

    Each event names the gateway ARN itself, so it is the prefix.
    """
    if not (
        isinstance(gateway_arn, str)
        and gateway_arn.startswith("arn:")
        and ":gateway/" in gateway_arn
    ):
        return None
    return DataEvents(AGENTCORE_GATEWAY, gateway_arn, frozenset({INVOKE_GATEWAY}))
