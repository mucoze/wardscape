"""Decide the key access, network exposure, request logging and threat protection of an account.

Sections 4 and 15 to 17 of docs/specs/azure-foundry-collector.md describe the mapping. Each function
returns a value and, when the value is unknown, the reason for the gap. Addresses, subnet ids,
private endpoints and log destinations are read only to decide the value and never copied.
"""

import ipaddress
from collections.abc import Sequence
from typing import Any, cast

from wardscape.model.nodes import NetworkExposure

# A value, and why it is not known when it is None.
type Reading[T] = tuple[T | None, str | None]

PROPERTIES_UNSTATED = "the account states no properties"
ODD_LOCAL_AUTH = "disableLocalAuth is not a boolean"
NETWORK_UNSTATED = "public network access is not stated"
NO_DEFAULT_ACTION = "the network rules state no default action"
ODD_RULE = "a network rule is not an address range"
DIAGNOSTICS_UNREAD = "diagnostic settings could not be read"
ODD_SETTING = "a diagnostic setting is not understood"
OTHER_GROUP = "a diagnostic setting enables a category group whose categories are not read"
NO_DESTINATION = "a diagnostic setting logs requests to no destination that is understood"
DEFENDER_UNREAD = "Defender for AI settings could not be read"
DEFENDER_UNSTATED = "the account lists no Defender for AI setting"
DEFENDER_UNCLEAR = "the Defender for AI settings disagree or state another value"
DEFENDER_MODEL = (
    "Defender for AI inspects Azure OpenAI models and a list of other models, which is not checked"
)

# Where a diagnostic setting sends logs. serviceBusRuleId, which Azure keeps for old settings, is
# not one of them: a setting that names only it leaves request logging unknown.
DESTINATIONS = (
    "workspaceId",
    "storageAccountId",
    "eventHubAuthorizationRuleId",
    "marketplacePartnerId",
)


def _object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _word(value: object) -> str:
    """An enumeration value in one case, so that a value Azure writes in another case matches."""
    return value.casefold() if isinstance(value, str) else ""


def _prefix_length(value: object) -> int | None:
    """The length of an address range such as 203.0.113.0/24, or None for another value."""
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_network(value, strict=False).prefixlen
    except ValueError:
        return None


def key_access(properties: object) -> Reading[bool]:
    """Whether the account accepts shared keys, from `disableLocalAuth`.

    Only `true` turns keys off. An account that never set it has no value, and Azure's built-in
    policy "Azure AI Services resources should have key access disabled" flags every account where
    it is not `true`; so absent and `null` mean that keys are accepted.
    """
    if not isinstance(properties, dict):
        return None, PROPERTIES_UNSTATED
    disabled = cast(dict[str, Any], properties).get("disableLocalAuth")
    if disabled is None:
        return True, None
    if isinstance(disabled, bool):
        return not disabled, None
    return None, ODD_LOCAL_AUTH


def network_exposure(properties: dict[str, Any]) -> Reading[NetworkExposure]:
    """Who can reach the account, from `publicNetworkAccess` and `networkAcls`."""
    access = _word(properties.get("publicNetworkAccess"))
    if access == "disabled":
        return NetworkExposure.PRIVATE, None
    if access != "enabled":
        return None, NETWORK_UNSTATED
    rules = properties.get("networkAcls")
    if rules is None:
        return NetworkExposure.PUBLIC, None
    if not isinstance(rules, dict):
        return None, ODD_RULE
    rules = cast(dict[str, Any], rules)
    action = _word(rules.get("defaultAction"))
    if action == "allow":
        return NetworkExposure.PUBLIC, None
    if action != "deny":
        return None, NO_DEFAULT_ACTION
    addresses = rules.get("ipRules", [])
    networks = rules.get("virtualNetworkRules", [])
    if not isinstance(addresses, list) or not isinstance(networks, list):
        return None, ODD_RULE
    lengths: list[int | None] = []
    for rule in cast(list[Any], addresses):
        lengths.append(_prefix_length(_object(rule).get("value")))
    # A range of every address opens the account whatever else the rules hold.
    if 0 in lengths:
        return NetworkExposure.PUBLIC, None
    if None in lengths:
        return None, ODD_RULE
    if lengths or networks:
        return NetworkExposure.RESTRICTED, None
    return NetworkExposure.PRIVATE, None


def request_logging(settings: Sequence[dict[str, Any]] | None) -> Reading[bool]:
    """Whether a diagnostic setting sends the RequestResponse log of the account somewhere."""
    if settings is None:
        return None, DIAGNOSTICS_UNREAD
    unclear: str | None = None
    for setting in settings:
        properties = _object(setting.get("properties"))
        logs = properties.get("logs", [])
        if not isinstance(logs, list):
            unclear = unclear or ODD_SETTING
            continue
        entries = [_object(entry) for entry in cast(list[Any], logs)]
        if any(not isinstance(entry.get("enabled"), bool) for entry in entries):
            unclear = unclear or ODD_SETTING
            continue
        enabled = [entry for entry in entries if entry.get("enabled") is True]
        requests = any(
            _word(entry.get("category")) == "requestresponse"
            or _word(entry.get("categoryGroup")) == "alllogs"
            for entry in enabled
        )
        destination = any(
            isinstance(properties.get(name), str) and properties.get(name) for name in DESTINATIONS
        )
        if requests and destination:
            return True, None
        if requests:
            unclear = unclear or NO_DESTINATION
        elif any(entry.get("categoryGroup") is not None for entry in enabled):
            unclear = unclear or OTHER_GROUP
    if unclear is not None:
        return None, unclear
    return False, None


def defender_state(settings: Sequence[dict[str, Any]] | None) -> Reading[bool]:
    """Whether Defender for AI protection is on for the account, from its listed settings."""
    if settings is None:
        return None, DEFENDER_UNREAD
    if not settings:
        return None, DEFENDER_UNSTATED
    states = {_word(_object(setting.get("properties")).get("state")) for setting in settings}
    if states == {"enabled"}:
        return True, None
    if states == {"disabled"}:
        return False, None
    return None, DEFENDER_UNCLEAR
