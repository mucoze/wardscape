"""SARIF 2.1.0 output for code scanning services."""

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from wardscape.checks.base import Rule
from wardscape.engine import Report
from wardscape.model.finding import Finding, Label, Severity, Status
from wardscape.reporting.text import (
    describe_acceptance,
    describe_test,
    history_notes,
    sanitize,
)

_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
# Code scanning services derive their severity labels from this score.
_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def render_sarif(
    report: Report, rules: tuple[Rule, ...], path: Path, category: str | None = None
) -> str:
    """Report failures as ``fail`` results and undecided rules as ``open`` results.

    A category becomes ``automationDetails.id`` (SARIF ``runAutomationDetails``), so that code
    scanning keeps the runs of several files from one upload apart. Without it the run has no id.
    """
    findings = (*report.with_status(Status.FAIL), *report.with_status(Status.UNKNOWN))
    indexes = {rule.metadata.id: index for index, rule in enumerate(rules)}
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "wardscape",
                "version": report.tool_version,
                "rules": [_rule(rule) for rule in rules],
            }
        },
        "results": [
            _result(finding, indexes[finding.rule_id], _uri(path), report.acceptances_read > 0)
            for finding in findings
        ],
    }
    if category:
        # The trailing slash ends the id after its category, leaving no run id part.
        run["automationDetails"] = {"id": f"{sanitize(category)}/"}
    notices = [
        *(notice for _, notice in report.gap_notices),
        *report.evidence_issues,
        *history_notes(report),
        *(
            f"The accepted risk {item.fingerprint} expired on {item.expires.isoformat()}, "
            "so its failure counts again."
            for item in report.expired_acceptances
        ),
        *(
            f"The accepted risk {item.fingerprint} was refused: {item.reason}, "
            "so its failure counts."
            for item in report.refused_acceptances
        ),
        *(
            f"The accepted risk {item.fingerprint} matches no failing finding."
            for item in report.unmatched_acceptances
        ),
    ]
    if notices:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "warning", "message": {"text": sanitize(notice)}}
                    for notice in notices
                ],
            }
        ]
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, indent=2)


def _rule(rule: Rule) -> dict[str, Any]:
    metadata = rule.metadata
    return {
        "id": metadata.id,
        "shortDescription": {"text": metadata.title},
        "fullDescription": {"text": metadata.description},
        "help": {"text": metadata.remediation},
        "defaultConfiguration": {"level": _level(metadata.severity)},
        "properties": {
            "security-severity": _SCORES[metadata.severity],
            "tags": ["security", *rule.references],
        },
    }


def _result(finding: Finding, rule_index: int, uri: str, suppressions_used: bool) -> dict[str, Any]:
    message = finding.message
    if finding.path:
        message += " Path: " + " -> ".join(step.node_name for step in finding.path)
    message += "".join(f" {describe_test(test)}" for test in finding.evidence)
    failed = finding.status is Status.FAIL
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "kind": "fail" if failed else "open",
        # SARIF requires the level "none" for every kind except "fail".
        "level": _level(finding.severity) if failed else "none",
        "message": {"text": sanitize(message)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"fullyQualifiedName": sanitize(finding.resource_id)}],
            }
        ],
        "partialFingerprints": {"wardscape/v1": finding.fingerprint},
    }
    # SARIF 3.27.23: either every result of a run has `suppressions` or none does.
    if suppressions_used:
        result["suppressions"] = []
    if finding.history:
        result["baselineState"] = "unchanged" if finding.history.label is Label.UNCHANGED else "new"
        result["properties"] = {
            "history": finding.history.label.value,
            "firstFailed": finding.history.first_failed.isoformat(),
        }
    if finding.acceptance:
        accepted = finding.acceptance
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": sanitize(describe_acceptance(accepted)),
                "properties": {
                    "owner": sanitize(accepted.owner),
                    "expires": accepted.expires.isoformat(),
                },
            }
        ]
    return result


def _level(severity: Severity) -> str:
    return "error" if severity.rank >= Severity.HIGH.rank else "warning"


def _uri(path: Path) -> str:
    """Use a path relative to the working directory, and never reveal directories outside it."""
    resolved, root = path.resolve(), Path.cwd()
    shown = resolved.relative_to(root) if resolved.is_relative_to(root) else Path(path.name)
    return quote(shown.as_posix())
