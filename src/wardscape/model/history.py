"""Finding history across runs: the file that records them and the labels in a report."""

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_serializer,
)

from wardscape.model.acceptance import Fingerprint
from wardscape.model.finding import Label, Presence, Severity

HISTORY_VERSION = 1
MAX_RUNS = 1000
MAX_FINDINGS = 100_000
MAX_BYTES = 50_000_000

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=1000)]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0, le=10_000_000)]


class HistoryRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    collected_at: AwareDatetime
    source: Identifier
    snapshot_digest: Digest
    tool_version: Identifier
    failed: Count
    unknown: Count
    gaps: Count

    @field_serializer("collected_at")
    def _collected_at(self, value: AwareDatetime) -> str:
        return value.isoformat()


class HistoryFinding(BaseModel):
    """A fingerprint that failed in a kept run, with its state in the latest run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fingerprint: Fingerprint
    rule_id: Identifier
    resource_id: Identifier
    severity: Severity
    first_failed: AwareDatetime
    last_failed: AwareDatetime
    status: Presence
    previous_status: Presence | None
    label: Label | None

    @field_serializer("first_failed", "last_failed")
    def _dates(self, value: AwareDatetime) -> str:
        return value.isoformat()


class HistoryFile(BaseModel):
    """The file of ``scan --history``. It holds only ids, severities, dates and counts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    history_version: Literal[1] = HISTORY_VERSION
    runs: tuple[HistoryRun, ...] = Field(max_length=MAX_RUNS)
    findings: tuple[HistoryFinding, ...] = Field(max_length=MAX_FINDINGS)


class ListedFailure(BaseModel):
    """A failure of the previous run that no longer fails."""

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    fingerprint: str
    rule_id: str
    resource_id: str
    severity: Severity
    first_failed: AwareDatetime
    last_failed: AwareDatetime


class RunHistory(BaseModel):
    """What changed since the previous run of a history file."""

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    earlier_runs: int
    previous_collected_at: AwareDatetime | None
    previous_source: str | None
    previous_tool_version: str | None
    started: bool = Field(description="True when this run is the first one of the history.")
    repeated: bool = Field(
        description="True when the same snapshot was scanned again with the same version."
    )
    resolved: tuple[ListedFailure, ...]
    no_longer_present: tuple[ListedFailure, ...]
    now_unknown: tuple[ListedFailure, ...]
