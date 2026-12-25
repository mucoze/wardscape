"""Turn Azure role assignments into access on the model deployments of a snapshot.

The access of a built-in role comes from a table taken from Microsoft's list of built-in roles;
any other role is unknown. Section 13 of docs/specs/azure-foundry-collector.md describes it.
Descriptions, creators and condition text of an assignment are never copied.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, cast

from wardscape.model.nodes import AccessLevel

READ, WRITE, ADMIN = AccessLevel.READ, AccessLevel.WRITE, AccessLevel.ADMIN

# Built-in role definition ids (the last segment of roleDefinitionId) and their access on a model
# deployment. read: read or use. write: change deployments, or change content of the account
# through data actions on Microsoft.CognitiveServices/* or OpenAI/*. admin: create role assignments.
BUILT_IN_ROLES: dict[str, AccessLevel] = {
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": READ,  # Reader
    "b59867f0-fa02-499b-be73-45a86b5b3e1c": READ,  # Cognitive Services Data Reader
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd": READ,  # Cognitive Services OpenAI User
    "eed3b665-ab3a-47b6-8f48-c9382fb1dad6": READ,  # Foundry Agent Consumer
    "142bfaed-a13f-4c2d-bed2-6db62c4a1009": READ,  # Foundry Project Runtime User
    "b24988ac-6180-42a0-ab88-20f7382dd24c": WRITE,  # Contributor
    "25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68": WRITE,  # Cognitive Services Contributor
    "a001fd3d-188f-4b5d-821b-7da978bf7442": WRITE,  # Cognitive Services OpenAI Contributor
    "b78c5d69-af96-48a3-bf8d-a8b4d589de94": WRITE,  # Azure AI Administrator
    "64702f94-c441-49e6-a78b-ef80e0188fee": WRITE,  # Azure AI Developer
    "a97b65f3-24c7-4388-baec-2e87135dc908": WRITE,  # Cognitive Services User
    "53ca6127-db72-4b80-b1b0-d745d6d5456d": WRITE,  # Foundry User, earlier Azure AI User
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": ADMIN,  # Owner
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": ADMIN,  # User Access Administrator
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": ADMIN,  # Role Based Access Control Administrator
    "c883944f-8b7b-4483-af10-35834be79c4a": ADMIN,  # Foundry Owner
    "e47c6f54-e4a2-4754-9501-8e0985b135e1": ADMIN,  # Foundry Account Owner
    "eadc314b-1a2d-4efa-be10-5d325db5065e": ADMIN,  # Foundry Project Manager
}

OTHER_ROLE = "a role that is not in the table of built-in roles is not evaluated"
CONDITION = "a role assignment has a condition, which is not evaluated"
PART_OF_ACCOUNT = "a role on a project or another part of an account is not mapped to deployments"
ODD_SCOPE = "a role assignment on a scope of an unexpected shape was skipped"

_ACCOUNTS = "/providers/microsoft.cognitiveservices/accounts/"
_MANAGEMENT_GROUPS = "/providers/microsoft.management/managementgroups/"
_SEGMENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}")


@dataclass(frozen=True)
class Grant:
    """Access on deployments. A missing account or deployment means every one of them."""

    account: str | None
    deployment: str | None
    access: AccessLevel | None


def read_assignments(
    items: Iterable[dict[str, Any]], subscription: str, group: str
) -> tuple[list[Grant], set[str]]:
    """The grants of a principal's role assignments, and the reasons why they may be incomplete."""
    grants: list[Grant] = []
    reasons: set[str] = set()
    whole = {"/", f"/subscriptions/{subscription}".lower()}
    base = f"/subscriptions/{subscription}/resourcegroups/{group}".lower()
    whole.add(base)
    for item in items:
        properties = _object(item.get("properties"))
        scope = properties.get("scope")
        if not isinstance(scope, str):
            continue
        # Azure resource ids are compared without regard to case.
        scope = scope.lower().rstrip("/") or "/"
        if scope in whole or scope.startswith(_MANAGEMENT_GROUPS):
            account = deployment = None
        elif scope.startswith(base + _ACCOUNTS):
            parts = scope[len(base + _ACCOUNTS) :].split("/")
            if not all(_SEGMENT.fullmatch(part) for part in parts):
                reasons.add(ODD_SCOPE)
                continue
            if len(parts) == 1:
                account, deployment = parts[0], None
            elif len(parts) == 3 and parts[1] == "deployments":
                account, deployment = parts[0], parts[2]
            else:
                reasons.add(PART_OF_ACCOUNT)
                continue
        else:
            # Another resource, such as a storage account, holds no node of the snapshot.
            continue
        role = properties.get("roleDefinitionId")
        access = (
            BUILT_IN_ROLES.get(role.rsplit("/", 1)[-1].lower()) if isinstance(role, str) else None
        )
        if access is None:
            reasons.add(OTHER_ROLE)
        condition = properties.get("condition")
        if isinstance(condition, str) and condition.strip():
            access = None
            reasons.add(CONDITION)
        grants.append(Grant(account, deployment, access))
    return grants, reasons


def access_on(
    grants: Iterable[Grant], account: str, deployment: str
) -> tuple[bool, AccessLevel | None]:
    """Whether any grant reaches the deployment, and the access: unknown unless it is certain.

    An unknown grant may give anything up to admin, so only a known admin makes the level certain.
    """
    known: list[AccessLevel] = []
    unknown = False
    reached = False
    for grant in grants:
        if grant.account is not None and grant.account != account.lower():
            continue
        if grant.deployment is not None and grant.deployment != deployment.lower():
            continue
        reached = True
        if grant.access is None:
            unknown = True
        else:
            known.append(grant.access)
    if not reached:
        return False, None
    highest = max(known, key=lambda level: level.rank) if known else None
    if unknown and highest is not ADMIN:
        return True, None
    return True, highest


def _object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}
