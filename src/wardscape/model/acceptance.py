"""A person's decision to keep a known failure for a limited time (ADR 0009)."""

from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

Fingerprint = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
Owner = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]

MAX_ENTRIES = 1000


class Acceptance(BaseModel):
    """One accepted failure. It is valid through the whole day of ``expires``."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    fingerprint: Fingerprint
    owner: Owner
    reason: Reason
    expires: date


class AcceptanceFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    accepted: tuple[Acceptance, ...]
