"""The organization policy file and what it changes (docs/specs/policy-and-custom-rules.md)."""

from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from wardscape.model.acceptance import Fingerprint, Owner
from wardscape.model.finding import Severity

RuleName = Annotated[str, StringConstraints(min_length=1, max_length=64)]
RulePath = Annotated[str, StringConstraints(min_length=1, max_length=200)]

MAX_RULE_FILES = 20
MAX_ACCEPTANCE_DAYS = 3650


class Policy(BaseModel):
    """A policy only makes a run stricter. No key loosens anything."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    fail_on: Severity | None = None
    fail_on_unknown: bool = False
    severity_floor: dict[RuleName, Severity] = Field(default_factory=dict, max_length=300)
    never_accept: tuple[RuleName, ...] = Field(default=(), max_length=300)
    max_acceptance_days: int | None = Field(default=None, ge=1, le=MAX_ACCEPTANCE_DAYS)
    rules: tuple[RulePath, ...] = Field(default=(), max_length=MAX_RULE_FILES)


class RefusedAcceptance(BaseModel):
    """An accepted-risk entry that the policy did not allow, so its failure counts again."""

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    fingerprint: Fingerprint
    owner: Owner
    expires: date
    reason: Literal["never accepted by policy", "expires later than the policy allows"]
