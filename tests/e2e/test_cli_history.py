"""Finding history through the command line (docs/specs/finding-history.md).

Intent: a scheduled scan reports what changed since the last run without changing any status,
severity, fingerprint or exit code. The five runs and their label counts are typed in the
specification's acceptance criteria.
"""

import copy
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from wardscape.cli import app
from wardscape.model.history import HistoryFile

ROOT = Path(__file__).parents[2]
DESK = ROOT / "examples" / "service-desk"
runner = CliRunner()
CANARY = "CANARY-VALUE-7731"


def write_runs(tmp_path: Path) -> list[Path]:
    """Vulnerable, partly fixed, regressed, the same again, hardened."""
    vulnerable = yaml.safe_load((DESK / "vulnerable.yaml").read_text())
    second = copy.deepcopy(vulnerable)
    second["agents"]["helpdesk-agent"]["audit_logging"] = True
    second["models"]["chat"]["prompt_attack_filter"] = True
    second["last_reviewed"] = second["last_reviewed"].replace(day=8)
    third = copy.deepcopy(second)
    third["agents"]["helpdesk-agent"]["audit_logging"] = False
    third["agents"]["helpdesk-agent"]["tools"] = [
        tool for tool in third["agents"]["helpdesk-agent"]["tools"] if "lookup-device" not in tool
    ]
    del third["tools"]["lookup-device"]
    del third["models"]["chat"]["request_logging"]
    third["last_reviewed"] = third["last_reviewed"].replace(day=15)
    fourth = copy.deepcopy(third)
    hardened = yaml.safe_load((DESK / "hardened.yaml").read_text())
    hardened["last_reviewed"] = hardened["last_reviewed"].replace(day=29)
    paths: list[Path] = []
    for number, document in enumerate((vulnerable, second, third, fourth, hardened), start=1):
        path = tmp_path / f"run{number}.yaml"
        path.write_text(yaml.safe_dump(document, sort_keys=False))
        paths.append(path)
    return paths


def scan(path: Path, history: Path | None, *options: str, fmt: str = "json") -> Any:
    arguments = ["scan", str(path), "-f", fmt, *options]
    if history is not None:
        arguments += ["--history", str(history)]
    return runner.invoke(app, arguments)


def labels(path: Path, history: Path) -> Counter[str]:
    result = scan(path, history)
    assert result.exit_code == 0, result.stderr
    report = json.loads(result.stdout)
    counts = Counter(
        item["history"]["label"] for item in report["findings"] if item["history"] is not None
    )
    for name in ("resolved", "no_longer_present", "now_unknown"):
        if report["history"][name]:
            counts[name] = len(report["history"][name])
    return counts


def test_five_runs_give_the_labels_of_the_specification(tmp_path: Path) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    assert labels(runs[0], history) == {"new": 29}
    assert labels(runs[1], history) == {"unchanged": 27, "resolved": 2}
    assert labels(runs[2], history) == {
        "unchanged": 22,
        "returning": 1,
        "no_longer_present": 4,
        "now_unknown": 1,
    }
    before = history.read_bytes()
    assert labels(runs[3], history) == {
        "unchanged": 22,
        "returning": 1,
        "no_longer_present": 4,
        "now_unknown": 1,
    }
    assert history.read_bytes() == before
    assert labels(runs[4], history) == {"resolved": 23}
    assert len(HistoryFile.model_validate_json(history.read_bytes()).runs) == 4


def test_new_plus_returning_equals_what_diff_introduces_and_the_other_lists_match(
    tmp_path: Path,
) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    reports = [json.loads(scan(run, history).stdout) for run in runs]
    # The fourth run repeats the third, so its labels are the third run's and diff has no pair.
    pairs = [(0, 1), (1, 2), (3, 4)]
    for earlier, later in pairs:
        before, after, report = runs[earlier], runs[later], reports[later]
        changes = json.loads(
            runner.invoke(app, ["diff", str(before), str(after), "-f", "json"]).stdout
        )
        introduced = {
            item["fingerprint"]
            for item in report["findings"]
            if item["history"] and item["history"]["label"] in ("new", "returning")
        }
        assert introduced == {item["fingerprint"] for item in changes["introduced"]}
        for name in ("resolved", "no_longer_present", "now_unknown"):
            assert {item["fingerprint"] for item in report["history"][name]} == {
                item["fingerprint"] for item in changes[name]
            }


def test_a_returning_failure_says_what_it_was_in_the_previous_run(tmp_path: Path) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    for run in runs[:2]:
        scan(run, history)
    report = json.loads(scan(runs[2], history).stdout)
    (returning,) = [
        item["history"]
        for item in report["findings"]
        if item["history"] and item["history"]["label"] == "returning"
    ]
    assert returning["previous_status"] == "pass"
    assert returning["first_failed"] == "2026-01-01T00:00:00Z"
    text = scan(runs[2], history, fmt="text").stdout
    assert "History: returning, first failed 2026-01-01, passed in the run of 2026-01-08" in text
    assert "Since the run of 2026-01-08" in text
    assert (
        "New: 0  Returning: 1  Unchanged: 22  Resolved: 0  No longer present: 4  Now unknown: 1"
        in text
    )


def test_first_run_and_changed_source_are_noted_in_text(tmp_path: Path) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    first = scan(runs[0], history, fmt="text").stdout
    assert "This is the first run of the history, so every failure is new." in first
    assert "History: new" in first
    second = scan(runs[1], history, fmt="text").stdout
    assert "labels compare different scopes" not in second
    other = yaml.safe_load(runs[1].read_text())
    other["name"] = "another application"
    other["last_reviewed"] = other["last_reviewed"].replace(day=20)
    changed = tmp_path / "other.yaml"
    changed.write_text(yaml.safe_dump(other, sort_keys=False))
    note = scan(changed, history, fmt="text").stdout
    assert "so the labels compare different scopes." in note


@pytest.mark.parametrize(
    "options", [[], ["--fail-on", "low"], ["--fail-on", "critical"], ["--fail-on-unknown"]]
)
def test_history_changes_no_status_severity_fingerprint_or_exit_code(
    tmp_path: Path, options: list[str]
) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    for run in runs:
        plain = scan(run, None, *options)
        recorded = scan(run, history, *options)
        assert recorded.exit_code == plain.exit_code
        summary = [
            (item["fingerprint"], item["status"], item["severity"])
            for item in json.loads(recorded.stdout)["findings"]
        ]
        assert summary == [
            (item["fingerprint"], item["status"], item["severity"])
            for item in json.loads(plain.stdout)["findings"]
        ]


def test_failing_exit_code_still_records_the_run(tmp_path: Path) -> None:
    history = tmp_path / "history.json"
    result = scan(write_runs(tmp_path)[0], history, "--fail-on", "low")
    assert result.exit_code == 1
    assert len(HistoryFile.model_validate_json(history.read_bytes()).runs) == 1


def test_html_and_sarif_carry_the_labels(tmp_path: Path) -> None:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    for run in runs[:3]:
        scan(run, history)
    sarif = json.loads(scan(runs[2], history, fmt="sarif").stdout)["runs"][0]["results"]
    states = Counter(
        (item["kind"], item.get("baselineState"), item.get("properties", {}).get("history"))
        for item in sarif
    )
    assert states == {
        ("fail", "unchanged", "unchanged"): 22,
        ("fail", "new", "returning"): 1,
        ("open", None, None): 2,
    }
    html = scan(runs[2], history, fmt="html").stdout
    assert "<dt>New or returning</dt><dd>1</dd>" in html
    assert "History:</strong> returning, first failed 2026-01-01" in html
    assert "<h2>Since the run of 2026-01-08</h2>" in html
    assert "<h3>No longer present" in html


def seeded(tmp_path: Path) -> tuple[Path, Path, dict[str, Any]]:
    runs = write_runs(tmp_path)
    history = tmp_path / "history.json"
    scan(runs[0], history)
    return runs[1], history, json.loads(history.read_text())


def test_ids_with_markup_and_control_characters_are_escaped(tmp_path: Path) -> None:
    run, history, document = seeded(tmp_path)
    for key, value in (("rule_id", "<b>rule</b>\x1b[31m"), ("resource_id", "<img src=x>\x07")):
        document["findings"][0][key] = value
    document["findings"][0]["fingerprint"] = "f" * 32
    document["findings"][0]["status"] = "fail"
    history.write_text(json.dumps(document))
    text = scan(run, history, fmt="text").stdout
    html = scan(run, history, fmt="html").stdout
    assert "\x1b" not in text and "\x07" not in text
    assert "\\x1b[31m" in text
    assert "<b>rule" not in html and "<img src=x>" not in html
    assert "&lt;b&gt;rule&lt;/b&gt;" in html


def bad_value(location: tuple[str, ...]) -> Any:
    def apply(document: dict[str, Any]) -> None:
        node: Any = document
        for key in location[:-1]:
            node = node[0] if key == "[0]" else node[key]
        node[location[-1]] = CANARY

    return apply


TYPED_FIELDS = [
    ("history_version",),
    ("runs", "[0]", "collected_at"),
    ("runs", "[0]", "snapshot_digest"),
    ("runs", "[0]", "failed"),
    ("runs", "[0]", "unknown"),
    ("runs", "[0]", "gaps"),
    ("findings", "[0]", "fingerprint"),
    ("findings", "[0]", "severity"),
    ("findings", "[0]", "first_failed"),
    ("findings", "[0]", "last_failed"),
    ("findings", "[0]", "status"),
    ("findings", "[0]", "previous_status"),
    ("findings", "[0]", "label"),
    ("runs",),
    ("findings",),
]


@pytest.mark.parametrize("location", TYPED_FIELDS, ids=[".".join(item) for item in TYPED_FIELDS])
def test_a_value_of_the_wrong_type_stops_the_run_without_repeating_it(
    tmp_path: Path, location: tuple[str, ...]
) -> None:
    run, history, document = seeded(tmp_path)
    bad_value(location)(document)
    history.write_text(json.dumps(document))
    before = history.read_bytes()
    result = scan(run, history)
    assert result.exit_code == 2
    assert result.stdout == "" and CANARY not in result.stderr
    assert "error: invalid history" in result.stderr
    assert history.read_bytes() == before


def reject(tmp_path: Path, content: str) -> Any:
    run = write_runs(tmp_path)[0]
    history = tmp_path / "history.json"
    history.write_text(content)
    result = scan(run, history)
    assert result.exit_code == 2
    assert result.stdout == "" and CANARY not in result.stderr
    assert history.read_text() == content
    return result


def test_unknown_key_duplicate_key_and_garbage_are_rejected(tmp_path: Path) -> None:
    _, _, document = seeded(tmp_path)
    document[CANARY] = 1
    reject(tmp_path, json.dumps(document))
    reject(tmp_path, '{"history_version": 1, "history_version": "' + CANARY + '"}')
    reject(tmp_path, CANARY)


def test_a_newer_history_version_is_rejected(tmp_path: Path) -> None:
    result = reject(tmp_path, json.dumps({"history_version": 2, "runs": [], "findings": []}))
    assert "newer than this release reads" in result.stderr


def test_the_same_fingerprint_twice_is_rejected(tmp_path: Path) -> None:
    run, history, document = seeded(tmp_path)
    document["findings"].append(document["findings"][0])
    history.write_text(json.dumps(document))
    result = scan(run, history)
    assert result.exit_code == 2 and "appears twice" in result.stderr


def test_more_runs_or_findings_than_the_limits_are_rejected(tmp_path: Path) -> None:
    run, history, document = seeded(tmp_path)
    runs = copy.deepcopy(document)
    runs["runs"] = document["runs"] * 1001
    history.write_text(json.dumps(runs))
    assert scan(run, history).exit_code == 2
    many = copy.deepcopy(document)
    many["findings"] = [
        {**document["findings"][0], "fingerprint": f"{number:032x}"} for number in range(100_001)
    ]
    history.write_text(json.dumps(many))
    result = scan(run, history)
    assert result.exit_code == 2 and result.stdout == ""


def test_a_file_over_50_mb_is_rejected(tmp_path: Path) -> None:
    run = write_runs(tmp_path)[0]
    history = tmp_path / "history.json"
    history.write_bytes(b" " * 50_000_001)
    result = scan(run, history)
    assert result.exit_code == 2 and "larger than 50 MB" in result.stderr


def test_a_failed_write_keeps_the_old_file_and_prints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, history, _ = seeded(tmp_path)
    before = history.read_bytes()

    def interrupted(source: Any, target: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "replace", interrupted)
    result = scan(run, history)
    assert result.exit_code == 2 and result.stdout == ""
    assert history.read_bytes() == before
    assert [item.name for item in tmp_path.iterdir() if item.name.endswith(".tmp")] == []


def test_run_1001_drops_the_oldest_run_and_findings_no_kept_run_has_failing(
    tmp_path: Path,
) -> None:
    run, history, document = seeded(tmp_path)
    template = document["runs"][0]
    stale = {
        **document["findings"][0],
        "fingerprint": "a" * 32,
        "status": "pass",
        "label": None,
        "previous_status": "fail",
        "last_failed": "2025-12-01T00:00:00+00:00",
    }
    document["runs"] = [
        {**template, "collected_at": "2025-12-01T00:00:00+00:00", "snapshot_digest": "0" * 64}
    ] + [
        {**template, "collected_at": "2025-12-15T00:00:00+00:00", "snapshot_digest": "1" * 64}
    ] * 999
    document["findings"].append(stale)
    history.write_text(json.dumps(document))
    assert scan(run, history).exit_code == 0
    written = json.loads(history.read_text())
    assert len(written["runs"]) == 1000
    assert written["runs"][0]["collected_at"] == "2025-12-15T00:00:00+00:00"
    assert written["runs"][-1]["collected_at"] == "2026-01-08T00:00:00+00:00"
    assert "a" * 32 not in {item["fingerprint"] for item in written["findings"]}


def test_a_missing_file_starts_a_history_and_the_file_is_sorted_and_indented(
    tmp_path: Path,
) -> None:
    history = tmp_path / "new.json"
    assert not history.exists()
    assert scan(write_runs(tmp_path)[0], history).exit_code == 0
    text = history.read_text()
    document = json.loads(text)
    assert text.startswith('{\n  "history_version": 1,\n  "runs": [')
    fingerprints = [item["fingerprint"] for item in document["findings"]]
    assert fingerprints == sorted(fingerprints) and len(fingerprints) == 29
    assert document["runs"][0]["collected_at"] == "2026-01-01T00:00:00+00:00"
    assert set(document["findings"][0]) == {
        "fingerprint",
        "rule_id",
        "resource_id",
        "severity",
        "first_failed",
        "last_failed",
        "status",
        "previous_status",
        "label",
    }


def test_the_history_directory_must_exist_or_the_run_exits_with_2(tmp_path: Path) -> None:
    result = scan(write_runs(tmp_path)[0], tmp_path / "missing" / "history.json")
    assert result.exit_code == 2 and result.stdout == ""
