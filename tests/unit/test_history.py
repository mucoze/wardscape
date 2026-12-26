"""The label table of docs/specs/finding-history.md, one row per test case."""

from datetime import UTC, datetime

import pytest

from wardscape.engine import Report
from wardscape.history import apply_history
from wardscape.model.finding import Finding, Severity, Status
from wardscape.model.history import HistoryFile

DIGESTS = ["a" * 64, "b" * 64, "c" * 64, "d" * 64]


def finding(status: Status) -> Finding:
    return Finding(
        rule_id="agent_without_audit_logging",
        title="t",
        status=status,
        severity=Severity.MEDIUM,
        resource_id="agent/helpdesk-agent",
        message="m",
        remediation="r",
    )


def report(day: int, status: Status | None, version: str = "0.3.0") -> Report:
    return Report(
        tool_version=version,
        snapshot_source="desk",
        snapshot_collected_at=datetime(2026, 1, day, tzinfo=UTC),
        resource_count=1,
        gaps=(),
        findings=() if status is None else (finding(status),),
        break_points=(),
    )


def record(*statuses: Status | None) -> tuple[Report, HistoryFile | None]:
    history: HistoryFile | None = None
    labelled = report(1, statuses[0])
    for day, status in enumerate(statuses, start=1):
        labelled, history = apply_history(report(day, status), history, DIGESTS[day - 1])
    return labelled, history


def failing_label(labelled: Report) -> tuple[str, str | None]:
    (item,) = labelled.findings
    assert item.history is not None
    return (
        item.history.label.value,
        item.history.previous_status and item.history.previous_status.value,
    )


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ((Status.FAIL,), ("new", None)),
        ((Status.FAIL, Status.FAIL), ("unchanged", None)),
        ((Status.PASS, Status.FAIL), ("new", None)),
        ((Status.UNKNOWN, Status.FAIL), ("new", None)),
        ((Status.FAIL, Status.PASS, Status.FAIL), ("returning", "pass")),
        ((Status.FAIL, Status.UNKNOWN, Status.FAIL), ("returning", "unknown")),
        ((Status.FAIL, None, Status.FAIL), ("returning", "absent")),
    ],
)
def test_a_failure_is_new_unchanged_or_returning(
    statuses: tuple[Status | None, ...], expected: tuple[str, str | None]
) -> None:
    assert failing_label(record(*statuses)[0]) == expected


@pytest.mark.parametrize(
    ("now", "listed"),
    [
        (Status.PASS, "resolved"),
        (None, "no_longer_present"),
        (Status.UNKNOWN, "now_unknown"),
    ],
)
def test_a_failure_that_stops_is_listed_by_what_it_is_now(now: Status | None, listed: str) -> None:
    labelled, _ = record(Status.FAIL, now)
    assert labelled.history is not None
    assert [item.rule_id for item in getattr(labelled.history, listed)] == [
        "agent_without_audit_logging"
    ]


def test_a_failure_that_was_not_failing_is_not_listed_when_it_stays_so() -> None:
    labelled, _ = record(Status.FAIL, Status.PASS, Status.PASS)
    assert labelled.history is not None and labelled.history.resolved == ()


def test_the_same_snapshot_and_version_repeat_the_labels_and_the_history() -> None:
    _, history = record(Status.FAIL, Status.PASS, Status.FAIL)
    again, kept = apply_history(report(3, Status.FAIL), history, DIGESTS[2])
    assert kept is history
    assert failing_label(again) == ("returning", "pass")
    assert again.history is not None and again.history.repeated
    assert again.history.previous_collected_at == datetime(2026, 1, 2, tzinfo=UTC)


def test_the_same_snapshot_from_another_version_is_a_new_run() -> None:
    _, history = record(Status.FAIL)
    _, kept = apply_history(report(1, Status.FAIL, version="0.4.0"), history, DIGESTS[0])
    assert kept is not history and len(kept.runs) == 2


def test_the_same_snapshot_and_version_with_other_results_is_a_new_run() -> None:
    _, history = record(Status.PASS)
    changed, kept = apply_history(report(1, Status.FAIL), history, DIGESTS[0])
    assert len(kept.runs) == 2
    assert failing_label(changed) == ("new", None)
