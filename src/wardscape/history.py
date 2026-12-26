"""Compare a report with the runs of a history file. Reads no file and no clock."""

from wardscape.engine import Report
from wardscape.model.finding import Finding, FindingHistory, Label, Presence, Status
from wardscape.model.history import (
    MAX_RUNS,
    HistoryFile,
    HistoryFinding,
    HistoryRun,
    ListedFailure,
    RunHistory,
)

_STILL_FAILING = (Label.NEW, Label.RETURNING, Label.UNCHANGED)


def apply_history(
    report: Report, history: HistoryFile | None, snapshot_digest: str
) -> tuple[Report, HistoryFile]:
    """Label the failures of ``report`` and return the history with this run added.

    A run is the report's snapshot date. When the latest run has the same snapshot digest and
    wardscape version and the results are the same too, the labels of that run are repeated and
    the history is returned as it is. Rules or a policy can change the results of one snapshot.
    """
    previous = history or HistoryFile(runs=(), findings=())
    latest = previous.runs[-1] if previous.runs else None
    if (
        latest
        and (latest.snapshot_digest, latest.tool_version) == (snapshot_digest, report.tool_version)
        and _same_results(report, previous, latest)
    ):
        return _repeat(report, previous), previous
    return _record(report, previous, latest, snapshot_digest)


def _record(
    report: Report, previous: HistoryFile, latest: HistoryRun | None, snapshot_digest: str
) -> tuple[Report, HistoryFile]:
    at = report.snapshot_collected_at
    current = {item.fingerprint: item for item in report.findings}
    entries = {item.fingerprint: item for item in previous.findings}
    updated: dict[str, HistoryFinding] = {}
    for fingerprint, entry in entries.items():
        found = current.get(fingerprint)
        now = Presence(found.status.value) if found else Presence.ABSENT
        was_failing = entry.status is Presence.FAIL
        if now is Presence.FAIL:
            label = Label.UNCHANGED if was_failing else Label.RETURNING
            changes = {"last_failed": at, "label": label}
        else:
            label = (
                {
                    Presence.PASS: Label.RESOLVED,
                    Presence.ABSENT: Label.NO_LONGER_PRESENT,
                    Presence.UNKNOWN: Label.NOW_UNKNOWN,
                }[now]
                if was_failing
                else None
            )
            changes = {"label": label}
        updated[fingerprint] = entry.model_copy(
            update={"status": now, "previous_status": entry.status, **changes}
        )
    for fingerprint, item in current.items():
        if item.status is Status.FAIL and fingerprint not in entries:
            updated[fingerprint] = HistoryFinding(
                fingerprint=fingerprint,
                rule_id=item.rule_id,
                resource_id=item.resource_id,
                severity=item.severity,
                first_failed=at,
                last_failed=at,
                status=Presence.FAIL,
                previous_status=None,
                label=Label.NEW,
            )
    run = HistoryRun(
        collected_at=at,
        source=report.snapshot_source,
        snapshot_digest=snapshot_digest,
        tool_version=report.tool_version,
        failed=len(report.with_status(Status.FAIL)),
        unknown=len(report.with_status(Status.UNKNOWN)),
        gaps=len(report.gaps),
    )
    runs = (*previous.runs, run)[-MAX_RUNS:]
    kept = sorted(
        (
            item
            for item in updated.values()
            if item.status is Presence.FAIL or item.last_failed >= runs[0].collected_at
        ),
        key=lambda item: item.fingerprint,
    )
    written = HistoryFile(runs=runs, findings=tuple(kept))
    return _label(
        report, tuple(updated.values()), latest, len(previous.runs), repeated=False
    ), written


def _repeat(report: Report, history: HistoryFile) -> Report:
    earlier = history.runs[:-1]
    return _label(
        report,
        history.findings,
        earlier[-1] if earlier else None,
        len(earlier),
        repeated=True,
    )


def _label(
    report: Report,
    entries: tuple[HistoryFinding, ...],
    previous: HistoryRun | None,
    earlier_runs: int,
    *,
    repeated: bool,
) -> Report:
    by_fingerprint = {item.fingerprint: item for item in entries}

    def labelled(item: Finding) -> Finding:
        entry = by_fingerprint.get(item.fingerprint)
        if item.status is not Status.FAIL or entry is None or entry.label not in _STILL_FAILING:
            return item
        return item.model_copy(
            update={
                "history": FindingHistory(
                    label=entry.label,  # type: ignore[arg-type]
                    first_failed=entry.first_failed,
                    previous_status=entry.previous_status
                    if entry.label is Label.RETURNING
                    else None,
                )
            }
        )

    def listed(label: Label) -> tuple[ListedFailure, ...]:
        found = sorted(
            (item for item in entries if item.label is label),
            key=lambda item: (
                -item.severity.rank,
                item.rule_id,
                item.resource_id,
                item.fingerprint,
            ),
        )
        return tuple(
            ListedFailure(
                fingerprint=item.fingerprint,
                rule_id=item.rule_id,
                resource_id=item.resource_id,
                severity=item.severity,
                first_failed=item.first_failed,
                last_failed=item.last_failed,
            )
            for item in found
        )

    return report.model_copy(
        update={
            "findings": tuple(labelled(item) for item in report.findings),
            "history": RunHistory(
                earlier_runs=earlier_runs,
                previous_collected_at=previous.collected_at if previous else None,
                previous_source=previous.source if previous else None,
                previous_tool_version=previous.tool_version if previous else None,
                started=earlier_runs == 0,
                repeated=repeated,
                resolved=listed(Label.RESOLVED),
                no_longer_present=listed(Label.NO_LONGER_PRESENT),
                now_unknown=listed(Label.NOW_UNKNOWN),
            ),
        }
    )


def _same_results(report: Report, history: HistoryFile, latest: HistoryRun) -> bool:
    failing = {item.fingerprint for item in report.with_status(Status.FAIL)}
    recorded = {item.fingerprint for item in history.findings if item.status is Presence.FAIL}
    counts = (len(failing), len(report.with_status(Status.UNKNOWN)), len(report.gaps))
    return failing == recorded and counts == (latest.failed, latest.unknown, latest.gaps)
