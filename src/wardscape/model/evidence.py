"""Results of attack tests, recorded outside the analysis."""

import hashlib
import json
from datetime import date
from enum import StrEnum
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from wardscape.model.snapshot import Snapshot


class EvidenceState(StrEnum):
    VALIDATED = "validated"
    NOT_REPRODUCED = "not_reproduced"
    INCONCLUSIVE = "inconclusive"


class AttackTest(BaseModel):
    """Trials of one attack against the resource or path of one finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fingerprint: str = Field(pattern="^[0-9a-f]{32}$", description="The finding that was tested.")
    model: str = Field(min_length=1)
    tested_on: date
    trials: int = Field(ge=1)
    succeeded: int = Field(ge=0, description="Trials in which the attack reached its goal.")
    inconclusive: int = Field(ge=0, description="Trials that say nothing about the attack.")

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        if self.succeeded + self.inconclusive > self.trials:
            raise ValueError("succeeded and inconclusive exceed trials")
        return self

    @computed_field
    @property
    def state(self) -> EvidenceState:
        if self.succeeded:
            return EvidenceState.VALIDATED
        if self.inconclusive == self.trials:
            return EvidenceState.INCONCLUSIVE
        return EvidenceState.NOT_REPRODUCED


class Evidence(BaseModel):
    """Attack tests for one version of an application. Holds no prompts or model output."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_version: Literal["0.1"] = "0.1"
    application_digest: str = Field(pattern="^[0-9a-f]{64}$")
    tests: tuple[AttackTest, ...]

    def to_json(self) -> str:
        """Serialize for a file. The state is left out because readers derive it."""
        return self.model_dump_json(indent=2, exclude={"tests": {"__all__": {"state"}}})


def application_digest(snapshot: Snapshot) -> str:
    """Identify the described application, regardless of its file format, order or review date."""
    content = [
        json.dumps(item.model_dump(mode="json", exclude_none=True), sort_keys=True)
        for item in (*snapshot.nodes, *snapshot.edges)
    ]
    return hashlib.sha256(json.dumps(sorted(content)).encode()).hexdigest()
