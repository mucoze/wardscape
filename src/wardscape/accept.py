"""Apply accepted risks to a finished report. Reads neither files nor the clock (ADR 0009)."""

from datetime import date

from wardscape.engine import Report
from wardscape.model.acceptance import Acceptance
from wardscape.model.finding import Status


def apply_acceptances(report: Report, acceptances: tuple[Acceptance, ...], today: date) -> Report:
    """Mark failures as accepted. Status, severity and fingerprints stay as they are."""
    failing = {item.fingerprint for item in report.with_status(Status.FAIL)}
    active = {item.fingerprint: item for item in acceptances if item.expires >= today}
    expired = tuple(
        item for item in acceptances if item.expires < today and item.fingerprint in failing
    )
    unmatched = tuple(item for item in acceptances if item.fingerprint not in failing)
    findings = tuple(
        item.model_copy(update={"acceptance": active[item.fingerprint]})
        if item.status is Status.FAIL and item.fingerprint in active
        else item
        for item in report.findings
    )
    return report.model_copy(
        update={
            "findings": findings,
            "unmatched_acceptances": unmatched,
            "expired_acceptances": expired,
            "acceptances_read": len(acceptances),
        }
    )
