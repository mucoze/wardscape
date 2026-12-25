"""Human-readable terminal output."""

from wardscape.break_points import BreakPoint
from wardscape.diff import Diff
from wardscape.engine import Report
from wardscape.model.acceptance import Acceptance
from wardscape.model.evidence import AttackTest, EvidenceState
from wardscape.model.external import ExternalFinding
from wardscape.model.finding import Finding, PathStep, Status


def sanitize(value: str) -> str:
    """Escape control characters so collected names cannot manipulate the terminal."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)


def render_text(report: Report) -> str:
    failed = report.with_status(Status.FAIL)
    unknown = report.with_status(Status.UNKNOWN)
    passed = report.with_status(Status.PASS)

    lines = [f"Analyzed {report.resource_count} resources from {report.snapshot_source}", ""]
    if report.gap_notices:
        lines.extend(f"NOTE     {notice}" for _, notice in report.gap_notices)
        lines.append("")
    for finding in (*failed, *unknown):
        lines.extend(_render_finding(finding, report.related_external(finding)))
    shared = [item for item in report.break_points if len(item.resolves) > 1]
    if shared:
        lines.append("Most effective single changes (make them in the application, then here)")
        lines.extend(f"  {describe_break_point(item)}" for item in shared[:3])
        lines.append("")
    for gap in report.gaps:
        lines.append(f"GAP      {gap.scope}: {gap.reason}")
    if report.gaps:
        lines.append("")
    if report.evidence_issues:
        lines.extend(f"EVIDENCE {issue}" for issue in report.evidence_issues)
        lines.append("")
    lines.extend(_acceptance_notes(report.unmatched_acceptances, report.expired_acceptances))
    listed = [item for item in report.external_findings if item.is_listed]
    lines.extend(f"PROWLER  {describe_external(item)}" for item in listed)
    if report.external_read:
        lines.extend([describe_external_summary(report), ""])
    if not report.findings:
        lines.append("No rule applied to this snapshot. This is not evidence of safety.")
    lines.append(
        f"Failed: {len(failed)}  Unknown: {len(unknown)}  "
        f"Passed: {len(passed)}  Collection gaps: {len(report.gaps)}"
        + (f"  Accepted: {len(report.accepted)}" if report.acceptances_read else "")
    )
    return "\n".join(sanitize(line) for line in lines)


def render_diff(diff: Diff) -> str:
    sections = (
        ("Introduced", diff.introduced),
        ("Resolved", diff.resolved),
        (
            "No longer present (resource or path is gone, not verified as fixed)",
            diff.no_longer_present,
        ),
        ("Now unknown (information is missing)", diff.now_unknown),
    )
    lines: list[str] = []
    for title, findings in sections:
        if findings:
            lines.append(title)
            lines.extend(f"  {item.severity.upper():<8} {item.message}" for item in findings)
            lines.append("")
    accepted = [item for item in diff.introduced if item.acceptance]
    if accepted:
        lines.append("Introduced failures that are accepted (they do not count towards --fail-on)")
        lines.extend(f"  {item.severity.upper():<8} {item.message}" for item in accepted)
        lines.append("")
    lines.extend(_acceptance_notes(diff.unmatched_acceptances, diff.expired_acceptances))
    if diff.gaps_after:
        lines.extend([f"The second file has {diff.gaps_after} collection gaps.", ""])
    summary = (
        f"Introduced: {len(diff.introduced)}  Resolved: {len(diff.resolved)}  "
        f"No longer present: {len(diff.no_longer_present)}  "
        f"Now unknown: {len(diff.now_unknown)}  Unchanged: {len(diff.unchanged)}"
    )
    count = sum(1 for item in (*diff.introduced, *diff.unchanged) if item.acceptance)
    lines.append(summary + (f"  Accepted: {count}" if count else ""))
    return "\n".join(sanitize(line) for line in lines)


def describe_acceptance(item: Acceptance) -> str:
    return f"Accepted by {item.owner} until {item.expires.isoformat()}: {item.reason}"


def _acceptance_notes(
    unmatched: tuple[Acceptance, ...], expired: tuple[Acceptance, ...]
) -> list[str]:
    lines = [
        f"ACCEPTED-RISK EXPIRED  {item.fingerprint} ({item.owner}, {item.expires.isoformat()}): "
        "the failure counts again"
        for item in expired
    ]
    lines.extend(
        f"ACCEPTED-RISK UNMATCHED  {item.fingerprint} ({item.owner}, {item.expires.isoformat()}): "
        "no failing finding has this fingerprint"
        for item in unmatched
    )
    return [*lines, ""] if lines else []


def describe_break_point(item: BreakPoint) -> str:
    value = item.fix.value
    shown = str(value).lower() if isinstance(value, bool) else value
    count = len(item.resolves)
    return (
        f"Set {item.fix.attribute} = {shown} on '{item.target}': "
        f"resolves {count} finding{'' if count == 1 else 's'}"
    )


def describe_external(item: ExternalFinding) -> str:
    return f"{item.status.upper()} {item.severity} {item.check_id} on {item.node_id}: {item.title}"


def describe_external_summary(report: Report) -> str:
    matched = report.external_read - report.external_unmatched
    return (
        f"Prowler results: {report.external_read} read, {matched} on resources of this snapshot, "
        f"{report.external_unmatched} on other resources. Passed and muted results are counted, "
        "not listed. They never change a finding."
    )


def describe_test(test: AttackTest) -> str:
    context = f"with {test.model} on {test.tested_on}"
    if test.state is EvidenceState.INCONCLUSIVE:
        return f"Inconclusive: none of {test.trials} trials gave a result {context}."
    count = f"{test.succeeded} of {test.trials} trials"
    if test.inconclusive:
        count += f" ({test.inconclusive} inconclusive)"
    if test.state is EvidenceState.VALIDATED:
        return f"Validated: the attack succeeded in {count} {context}."
    return (
        f"Not reproduced: the attack succeeded in {count} {context}. "
        "This is not evidence of safety."
    )


def _render_finding(finding: Finding, related: tuple[ExternalFinding, ...] = ()) -> list[str]:
    label = finding.severity.upper() if finding.status is Status.FAIL else "UNKNOWN"
    lines = [f"{label:<8} {finding.title}", f"  {finding.message}"]
    if finding.path:
        lines.append("  Path:")
        lines.extend(f"    {_render_step(step)}" for step in finding.path)
    lines.extend(f"  {describe_test(test)}" for test in finding.evidence)
    if finding.acceptance:
        lines.append(f"  {describe_acceptance(finding.acceptance)}")
    lines.extend(f"  Prowler: {describe_external(item)}" for item in related)
    lines.append(f"  Fix: {finding.remediation}")
    lines.extend(f"  Maps to: {reference}" for reference in finding.references)
    lines.extend([f"  Rule: {finding.rule_id}  Fingerprint: {finding.fingerprint}", ""])
    return lines


def _render_step(step: PathStep) -> str:
    text = f"{step.node_name} [{step.node_kind}, {step.node_provenance}]"
    return text if step.link_provenance is None else f"-> {text} (link: {step.link_provenance})"
