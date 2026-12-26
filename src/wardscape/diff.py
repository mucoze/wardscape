"""Compare two reports by finding fingerprint."""

from pydantic import BaseModel, ConfigDict

from wardscape.engine import REPORT_VERSION, Report
from wardscape.model.acceptance import Acceptance
from wardscape.model.finding import Finding, Severity, Status
from wardscape.model.policy import RefusedAcceptance


class Diff(BaseModel):
    """Changes in failures between two reports.

    A failure counts as resolved only if the rule now passes. If the resource or path is gone, or
    the rule can no longer decide, the failure is listed separately.
    """

    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)

    report_version: str = REPORT_VERSION
    introduced: tuple[Finding, ...]
    resolved: tuple[Finding, ...]
    no_longer_present: tuple[Finding, ...]
    now_unknown: tuple[Finding, ...]
    unchanged: tuple[Finding, ...]
    gaps_after: int
    # Accepted risks (ADR 0009), judged against the second report.
    unmatched_acceptances: tuple[Acceptance, ...] = ()
    expired_acceptances: tuple[Acceptance, ...] = ()
    refused_acceptances: tuple[RefusedAcceptance, ...] = ()

    def introduces_at(self, threshold: Severity) -> bool:
        return any(
            item.severity.rank >= threshold.rank and item.acceptance is None
            for item in self.introduced
        )


def compare(before: Report, after: Report) -> Diff:
    old_failures = {item.fingerprint: item for item in before.with_status(Status.FAIL)}
    current = {item.fingerprint: item for item in after.findings}

    def old_with(status: Status | None) -> tuple[Finding, ...]:
        return tuple(
            item
            for fingerprint, item in old_failures.items()
            if (found.status if (found := current.get(fingerprint)) else None) is status
        )

    return Diff(
        introduced=tuple(
            item for item in after.with_status(Status.FAIL) if item.fingerprint not in old_failures
        ),
        resolved=old_with(Status.PASS),
        no_longer_present=old_with(None),
        now_unknown=old_with(Status.UNKNOWN),
        unchanged=old_with(Status.FAIL),
        gaps_after=len(after.gaps),
        unmatched_acceptances=after.unmatched_acceptances,
        expired_acceptances=after.expired_acceptances,
        refused_acceptances=after.refused_acceptances,
    )
