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
    describe_test,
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
    return environment.get_template("report.html.j2").render(
        report=report,
        failed=report.with_status(Status.FAIL),
        unknown=report.with_status(Status.UNKNOWN),
        passed=report.with_status(Status.PASS),
        accepted=report.accepted,
        path_gap_notice=report.path_gap_notice,
        external=[item for item in report.external_findings if item.is_listed],
        external_summary=describe_external_summary(report) if report.external_read else "",
        changes=[
            describe_break_point(item) for item in report.break_points if len(item.resolves) > 1
        ][:3],
    )
