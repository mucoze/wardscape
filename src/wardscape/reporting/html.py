"""Self-contained HTML report without scripts or external resources."""

from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from wardscape.engine import Report
from wardscape.model.finding import Status
from wardscape.reporting.text import (
    describe_acceptance,
    describe_break_point,
    describe_external,
    describe_external_summary,
    describe_history,
    describe_listed,
    describe_test,
    history_counts,
    history_lists,
    history_notes,
    history_summary,
    sanitize,
)


def _finalize(value: Any) -> Any:
    # Macro output is Markup whose values were already sanitized and escaped.
    return sanitize(value) if isinstance(value, str) and not isinstance(value, Markup) else value


def render_html(report: Report) -> str:
    environment = Environment(
        loader=PackageLoader("wardscape", "reporting"),
        autoescape=True,
        finalize=_finalize,
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,
    )
    environment.filters["describe_test"] = describe_test
    environment.filters["describe_external"] = describe_external
    environment.filters["describe_acceptance"] = describe_acceptance
    environment.filters["describe_listed"] = describe_listed
    return environment.get_template("report.html.j2").render(
        report=report,
        failed=report.with_status(Status.FAIL),
        unknown=report.with_status(Status.UNKNOWN),
        passed=report.with_status(Status.PASS),
        accepted=report.accepted,
        gap_notices=report.gap_notices,
        history_lines={
            item.fingerprint: describe_history(item, report.history)
            for item in report.findings
            if item.history and report.history
        },
        history_notes=history_notes(report),
        history_counts=history_counts(report),
        history_summary=history_summary(report) if report.history else "",
        history_lists=[
            (title, found)
            for title, found in (history_lists(report.history) if report.history else ())
            if found
        ]
        if report.history and report.history.previous_collected_at
        else [],
        external=[item for item in report.external_findings if item.is_listed],
        external_summary=describe_external_summary(report) if report.external_read else "",
        changes=[
            describe_break_point(item) for item in report.break_points if len(item.resolves) > 1
        ][:3],
    )
