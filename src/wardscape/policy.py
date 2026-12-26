"""Apply an organization policy to a finished report. Reads neither files nor the clock."""

from datetime import date, timedelta

from wardscape.engine import Report
from wardscape.model.finding import Finding, PolicyEffect, Severity, Status
from wardscape.model.policy import Policy, RefusedAcceptance


def stricter_threshold(policy: Policy, flag: Severity | None) -> Severity | None:
    """The lower severity wins: it fails more runs."""
    chosen = [item for item in (policy.fail_on, flag) if item is not None]
    return min(chosen, key=lambda item: item.rank, default=None)


def apply_policy(report: Report, policy: Policy, today: date) -> Report:
    """Raise severities and refuse acceptances. Status and fingerprints stay as they are."""
    refused: list[RefusedAcceptance] = []
    latest = (
        None
        if policy.max_acceptance_days is None
        else today + timedelta(days=policy.max_acceptance_days)
    )
    findings: list[Finding] = []
    for item in report.findings:
        update: dict[str, object] = {}
        if item.status is Status.FAIL:
            floor = policy.severity_floor.get(item.rule_id)
            if floor is not None and item.severity.rank < floor.rank:
                update["severity"] = floor
                update["policy"] = PolicyEffect(raised_from=item.severity)
            entry = item.acceptance
            if entry is not None:
                reason = None
                if item.rule_id in policy.never_accept:
                    reason = "never accepted by policy"
                elif latest is not None and entry.expires > latest:
                    reason = "expires later than the policy allows"
                if reason is not None:
                    update["acceptance"] = None
                    refused.append(
                        RefusedAcceptance.model_validate(
                            {**entry.model_dump(exclude={"reason"}), "reason": reason}
                        )
                    )
        findings.append(item.model_copy(update=update) if update else item)
    findings.sort(key=lambda item: (-item.severity.rank, item.rule_id, item.fingerprint))
    return report.model_copy(
        update={
            "findings": tuple(findings),
            "refused_acceptances": tuple(refused),
            "policy_read": True,
        }
    )
