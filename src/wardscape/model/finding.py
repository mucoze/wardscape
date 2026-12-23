"""Rule results and their stable identity."""

import hashlib
import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, computed_field

from wardscape.model.acceptance import Acceptance
from wardscape.model.evidence import AttackTest
from wardscape.model.nodes import Provenance


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - a result status, not a password
    FAIL = "fail"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class PathStep(BaseModel):
    """One resource on an attack path.

    ``link_provenance`` describes the relationship leading to this resource and is
    ``None`` for the first step.
    """

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    node_id: str
    node_name: str
    node_kind: str
    node_provenance: Provenance
    link_provenance: Provenance | None = None


class Fix(BaseModel):
    """One attribute change that is enough to resolve a finding.

    The attribute belongs to the resource ``node_id``. When ``source`` is set, it belongs to the
    relationship from ``source`` to ``node_id``.
    """

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    node_id: str
    source: str | None = None
    attribute: str
    value: bool | str


class Finding(BaseModel):
    """The outcome of one rule for one resource or path."""

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    rule_id: str
    title: str
    status: Status
    severity: Severity
    resource_id: str
    message: str
    remediation: str
    references: tuple[str, ...] = ()
    path: tuple[PathStep, ...] = ()
    fixes: tuple[Fix, ...] = Field(
        default=(), description="Alternatives. Each one resolves the finding on its own."
    )
    evidence: tuple[AttackTest, ...] = Field(
        default=(), description="Attack tests. They never change the status or the severity."
    )
    acceptance: Acceptance | None = Field(
        default=None,
        description="Set when a person accepted this failure. The status and severity stay.",
    )

    @computed_field
    @property
    def fingerprint(self) -> str:
        """Identity that survives wording, status and severity changes."""
        identity = [self.rule_id, self.resource_id, [step.node_id for step in self.path]]
        return hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
