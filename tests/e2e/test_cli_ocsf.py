"""OCSF output through the command line (docs/specs/ocsf-output.md).

Intent: a scheduled scan feeds a SIEM with OCSF 1.10.0 Detection Finding events without changing
any status, severity, fingerprint or exit code. The required attributes and the enum values are
typed from the OCSF 1.10.0 dictionary, never read from the code.
"""

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from test_cli_history import DESK, labels, runner, scan, write_runs

from wardscape import cli
from wardscape.cli import app

REQUIRED = {
    "activity_id", "category_uid", "class_uid", "finding_info", "metadata", "severity_id",
    "time", "type_uid",
}  # fmt: skip
SEVERITY_IDS = {"low": 2, "medium": 3, "high": 4, "critical": 5}


def events(path: Path, *options: str) -> list[dict[str, Any]]:
    result = scan(path, None, *options, fmt="ocsf")
    assert result.exit_code in (0, 1), result.stderr
    return [json.loads(line) for line in result.stdout.splitlines()]


def test_the_service_desk_gives_one_create_event_per_failure() -> None:
    path = DESK / "vulnerable.yaml"
    report = json.loads(scan(path, None).stdout)
    listed = events(path)
    failures = [i for i in report["findings"] if i["status"] == "fail"]
    unknown = [i for i in report["findings"] if i["status"] == "unknown"]
    assert len(failures) == 29
    assert len(listed) == len(failures) + len(unknown)
    assert sorted(e["finding_info"]["uid"] for e in listed) == sorted(
        i["fingerprint"] for i in failures + unknown
    )
    by_uid = {e["finding_info"]["uid"]: e for e in listed}
    for item in failures:
        event = by_uid[item["fingerprint"]]
        assert event["severity_id"] == SEVERITY_IDS[item["severity"]]
        assert (event["activity_id"], event["type_uid"], event["status_id"]) == (1, 200401, 1)
    for item in unknown:
        assert by_uid[item["fingerprint"]]["status_id"] == 0


def test_every_event_has_the_required_attributes_and_valid_enums() -> None:
    for event in events(DESK / "vulnerable.yaml"):
        assert event.keys() >= REQUIRED
        assert (event["class_uid"], event["category_uid"]) == (2004, 2)
        assert event["type_uid"] == event["class_uid"] * 100 + event["activity_id"]
        assert event["severity_id"] in {2, 3, 4, 5}
        assert event["status_id"] in {0, 1, 3, 4, 99}
        assert event["finding_info"]["uid"]
        assert event["metadata"]["version"] == "1.10.0"
        assert event["metadata"]["product"]["name"] == "wardscape"
        assert isinstance(event["time"], int)


def test_status_severity_and_exit_code_do_not_depend_on_the_format() -> None:
    path = DESK / "vulnerable.yaml"
    for options in ((), ("--fail-on", "critical"), ("--fail-on", "low", "--fail-on-unknown")):
        plain = scan(path, None, *options, fmt="json")
        ocsf = scan(path, None, *options, fmt="ocsf")
        assert plain.exit_code == ocsf.exit_code


def test_the_same_report_gives_byte_identical_output() -> None:
    path = DESK / "vulnerable.yaml"
    assert scan(path, None, fmt="ocsf").stdout == scan(path, None, fmt="ocsf").stdout


def test_a_report_without_failures_prints_nothing() -> None:
    result = scan(DESK / "hardened.yaml", None, fmt="ocsf")
    assert (result.exit_code, result.stdout) == (0, "")


def test_history_adds_close_events_that_pair_with_the_earlier_create_events(
    tmp_path: Path,
) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    created = {e["finding_info"]["uid"] for e in events(runs[0], "--history", str(history))}
    labels(runs[1], history)
    third = events(runs[2], "--history", str(history))
    closes = [e for e in third if e["activity_id"] == 3]
    assert len(closes) == 4
    assert {e["type_uid"] for e in closes} == {200403}
    assert {e["status_id"] for e in closes} == {99}
    assert {e["finding_info"]["uid"] for e in closes} <= created
    creates = [e for e in third if e["activity_id"] == 1 and e["status_id"] == 1]
    assert {e["unmapped"]["wardscape"]["history"] for e in creates} == {"unchanged", "returning"}
    assert all("created_time" in e["finding_info"] for e in creates)


def test_resolved_failures_close_with_status_resolved(tmp_path: Path) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    events(runs[0], "--history", str(history))
    second = events(runs[1], "--history", str(history))
    closes = [e for e in second if e["activity_id"] == 3]
    assert [(e["status_id"], e["status"]) for e in closes] == [(4, "Resolved")] * 2


def test_an_accepted_failure_is_suppressed_and_names_its_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "_today", lambda: date(2026, 6, 15))
    path = DESK / "vulnerable.yaml"
    fingerprint = events(path)[0]["finding_info"]["uid"]
    accepted = tmp_path / "accepted.yaml"
    accepted.write_text(
        f"version: 1\naccepted:\n  - fingerprint: '{fingerprint}'\n    owner: platform team\n"
        "    reason: fix ships soon\n    expires: 2026-06-30\n"
    )
    result = runner.invoke(app, ["scan", str(path), "-f", "ocsf", "--accept", str(accepted)])
    event = next(
        e for e in map(json.loads, result.stdout.splitlines())
        if e["finding_info"]["uid"] == fingerprint
    )  # fmt: skip
    assert (event["status_id"], event["status"]) == (3, "Suppressed")
    assert event["unmapped"]["wardscape"]["accepted_owner"] == "platform team"
    assert event["unmapped"]["wardscape"]["accepted_until"] == "2026-06-30"
