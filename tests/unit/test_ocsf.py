"""Escaping in OCSF events (docs/specs/ocsf-output.md, threat model row on SIEM injection)."""

import json
from datetime import UTC, datetime

from wardscape.engine import Report
from wardscape.model.finding import Finding, Severity, Status
from wardscape.reporting.ocsf import render_ocsf

HOSTILE = 'agent/"x"\n<script>alert(1)</script>\x1b[31m'


def test_a_hostile_resource_id_and_message_stay_on_one_escaped_line() -> None:
    finding = Finding(
        rule_id="r",
        title="t\nu",
        status=Status.FAIL,
        severity=Severity.HIGH,
        resource_id=HOSTILE,
        message=HOSTILE,
        remediation=HOSTILE,
    )
    report = Report(
        tool_version="0.3.0",
        snapshot_source="s",
        snapshot_collected_at=datetime(2026, 1, 1, tzinfo=UTC),
        resource_count=1,
        gaps=(),
        findings=(finding,),
        break_points=(),
    )
    output = render_ocsf(report)
    assert len(output.splitlines()) == 1
    assert "\x1b" not in output
    event = json.loads(output)
    assert event["resources"][0]["uid"] == 'agent/"x"\\n<script>alert(1)</script>\\x1b[31m'
    assert event["time"] == 1767225600000
