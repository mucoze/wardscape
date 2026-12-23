"""Results of other tools, shown as context next to the findings.

They never change the status or severity of a finding, or the exit code (ADR 0007).
"""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ExternalStatus(StrEnum):
    PASS = "pass"  # noqa: S105 - a result status, not a password
    FAIL = "fail"
    MANUAL = "manual"


class ExternalResult(BaseModel):
    """One result as read from a file, before it is matched to resources."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str = Field(min_length=1)
    status: ExternalStatus
    muted: bool
    severity: str = Field(min_length=1)
    title: str
    # Identifiers such as ARNs. They are used for matching and never reported.
    resource_uids: tuple[str, ...]


class ExternalFinding(BaseModel):
    """A result of another tool on a resource of the snapshot."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_serialization_defaults_required=True
    )

    source: Literal["prowler"] = "prowler"
    check_id: str = Field(min_length=1)
    status: ExternalStatus
    muted: bool
    severity: str = Field(min_length=1)
    title: str
    node_id: str = Field(min_length=1)

    @property
    def is_listed(self) -> bool:
        """Whether text and HTML reports list the result. Others are only counted."""
        return self.status is not ExternalStatus.PASS and not self.muted
