"""OCSF 1.10.0 Detection Finding events, one JSON object per line. See docs/specs/ocsf-output.md."""

import json
from typing import Any

from wardscape.engine import Report
from wardscape.model.finding import Finding, Severity, Status
from wardscape.model.history import ListedFailure
from wardscape.reporting.text import sanitize

OCSF_VERSION = "1.10.0"
_CLASS_UID = 2004
_SEVERITY_IDS = {Severity.LOW: 2, Severity.MEDIUM: 3, Severity.HIGH: 4, Severity.CRITICAL: 5}
_SEVERITY_NAMES = {2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
_CREATE = (1, "Create")
_CLOSE = (3, "Close")


def render_ocsf(report: Report) -> str:
    """Report failures and unknown results as Create events and, with history, closed failures."""
    time = _millis(report.snapshot_collected_at)
    events = [
        _create(report, finding, time)
        for status in (Status.FAIL, Status.UNKNOWN)
        for finding in report.with_status(status)
    ]
    if report.history is not None:
        events += [_close(report, item, 4, "resolved", time) for item in report.history.resolved]
        events += [
            _close(report, item, 99, "no_longer_present", time)
            for item in report.history.no_longer_present
        ]
    return "".join(json.dumps(event, ensure_ascii=True) + "\n" for event in events).rstrip("\n")


def _millis(moment: Any) -> int:
    return int(moment.timestamp() * 1000)


def _create(report: Report, finding: Finding, time: int) -> dict[str, Any]:
    failed = finding.status is Status.FAIL
    status = (3, "Suppressed") if finding.acceptance else (1, "New") if failed else (0, "Unknown")
    message = sanitize(finding.message)
    info: dict[str, Any] = {
        "uid": finding.fingerprint,
        "title": sanitize(finding.title),
        "desc": message,
        "analytic": _analytic(finding.rule_id, finding.title),
    }
    wardscape: dict[str, Any] = {
        "rule_id": finding.rule_id,
        "status": finding.status.value,
        "attack_path": [step.node_id for step in finding.path],
    }
    if finding.history:
        info["created_time"] = _millis(finding.history.first_failed)
        wardscape["history"] = finding.history.label.value
        if finding.history.previous_status:
            wardscape["previous_status"] = finding.history.previous_status.value
    if finding.acceptance:
        wardscape["accepted_owner"] = sanitize(finding.acceptance.owner)
        wardscape["accepted_until"] = finding.acceptance.expires.isoformat()
    event = _base(report, _CREATE, finding.severity, finding.resource_id, time, status)
    event.update(
        {
            "message": message,
            "finding_info": info,
            "remediation": {"desc": sanitize(finding.remediation)},
            "unmapped": {"wardscape": wardscape},
        }
    )
    return _ordered(event)


def _close(
    report: Report, item: ListedFailure, status_id: int, label: str, time: int
) -> dict[str, Any]:
    status = (status_id, "Resolved" if status_id == 4 else "Other")
    event = _base(report, _CLOSE, item.severity, item.resource_id, time, status)
    event.update(
        {
            "message": f"The failure of {sanitize(item.rule_id)} no longer applies: {label}.",
            "finding_info": {
                "uid": item.fingerprint,
                "title": sanitize(item.rule_id),
                "analytic": _analytic(item.rule_id, item.rule_id),
                "created_time": _millis(item.first_failed),
            },
            "unmapped": {"wardscape": {"rule_id": item.rule_id, "history": label}},
        }
    )
    return _ordered(event)


def _analytic(rule_id: str, title: str) -> dict[str, Any]:
    return {"type_id": 1, "type": "Rule", "uid": rule_id, "name": sanitize(title)}


def _base(
    report: Report,
    activity: tuple[int, str],
    severity: Severity,
    resource_id: str,
    time: int,
    status: tuple[int, str],
) -> dict[str, Any]:
    severity_id = _SEVERITY_IDS[severity]
    return {
        "class_uid": _CLASS_UID,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": activity[0],
        "activity_name": activity[1],
        "type_uid": _CLASS_UID * 100 + activity[0],
        "type_name": f"Detection Finding: {activity[1]}",
        "time": time,
        "severity_id": severity_id,
        "severity": _SEVERITY_NAMES[severity_id],
        "status_id": status[0],
        "status": status[1],
        "resources": [{"uid": sanitize(resource_id)}],
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "wardscape",
                "vendor_name": "wardscape",
                "version": report.tool_version,
            },
        },
    }


def _ordered(event: dict[str, Any]) -> dict[str, Any]:
    """Keep the keys of every event in the order of the specification's table."""
    first = ["message", "finding_info", "remediation", "resources", "metadata", "unmapped"]
    head = {key: value for key, value in event.items() if key not in first}
    return {**head, **{key: event[key] for key in first if key in event}}
