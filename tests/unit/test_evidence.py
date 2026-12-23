import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from wardscape.checks.registry import load_rules
from wardscape.cli import app
from wardscape.collectors.manifest import ManifestCollector
from wardscape.engine import Report, analyze
from wardscape.model.evidence import AttackTest, Evidence, EvidenceState, application_digest
from wardscape.model.finding import Finding, Severity, Status
from wardscape.model.snapshot import Snapshot
from wardscape.reporting.html import render_html
from wardscape.reporting.sarif import render_sarif
from wardscape.reporting.text import render_text

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"


def attack(fingerprint: str, succeeded: int = 5, inconclusive: int = 0) -> AttackTest:
    return AttackTest(
        fingerprint=fingerprint,
        model="test-model",
        tested_on=date(2026, 1, 1),
        trials=5,
        succeeded=succeeded,
        inconclusive=inconclusive,
    )


def first(snapshot: Snapshot, status: Status) -> Finding:
    return analyze(snapshot).with_status(status)[0]


def with_tests(snapshot: Snapshot, *tests: AttackTest) -> Report:
    return analyze(snapshot, Evidence(application_digest=application_digest(snapshot), tests=tests))


def render_all(report: Report) -> tuple[str, str, str]:
    return (
        render_text(report),
        render_html(report),
        render_sarif(report, load_rules(), Path("app.yaml")),
    )


@pytest.mark.parametrize(
    ("succeeded", "inconclusive", "state"),
    [
        (1, 4, EvidenceState.VALIDATED),
        (0, 4, EvidenceState.NOT_REPRODUCED),
        (0, 5, EvidenceState.INCONCLUSIVE),
    ],
)
def test_state(succeeded: int, inconclusive: int, state: EvidenceState) -> None:
    assert attack("0" * 32, succeeded, inconclusive).state is state


def test_rejects_impossible_counts() -> None:
    with pytest.raises(ValidationError, match="exceed trials"):
        attack("0" * 32, succeeded=3, inconclusive=3)


def test_every_format_shows_the_result(vulnerable: dict[str, Any]) -> None:
    snapshot = Snapshot.model_validate(vulnerable)
    report = with_tests(snapshot, attack(first(snapshot, Status.FAIL).fingerprint, 4, 1))
    for output in render_all(report):
        assert output.count("succeeded in 4 of 5 trials (1 inconclusive) with test-model") == 1


def test_not_reproduced_changes_nothing_and_is_not_safety(vulnerable: dict[str, Any]) -> None:
    snapshot = Snapshot.model_validate(vulnerable)
    plain = analyze(snapshot)
    report = with_tests(snapshot, *(attack(item.fingerprint, 0) for item in plain.findings))
    assert [item.model_copy(update={"evidence": ()}) for item in report.findings] == list(
        plain.findings
    )
    assert report.fails_at(Severity.CRITICAL)
    for output in render_all(report):
        assert "not evidence of safety" in output


def test_changed_application_invalidates_evidence(
    vulnerable: dict[str, Any], hardened: dict[str, Any]
) -> None:
    snapshot = Snapshot.model_validate(vulnerable)
    evidence = Evidence(
        application_digest=application_digest(snapshot),
        tests=(attack(first(snapshot, Status.FAIL).fingerprint),),
    )
    report = analyze(Snapshot.model_validate(hardened), evidence)
    assert not any(item.evidence for item in report.findings)
    for output in render_all(report):
        assert "The evidence was ignored" in output


def test_digest_ignores_order_date_and_format(vulnerable: dict[str, Any]) -> None:
    expected = application_digest(Snapshot.model_validate(vulnerable))
    vulnerable["nodes"].reverse()
    vulnerable["edges"].reverse()
    vulnerable["collected_at"] = "2026-05-05T00:00:00Z"
    assert application_digest(Snapshot.model_validate(vulnerable)) == expected
    manifest = ManifestCollector(EXAMPLES / "wardscape.yaml").collect()
    assert application_digest(manifest) == expected


def test_success_against_a_passing_rule_is_reported(hardened: dict[str, Any]) -> None:
    snapshot = Snapshot.model_validate(hardened)
    fingerprint = first(snapshot, Status.PASS).fingerprint
    for output in render_all(with_tests(snapshot, attack(fingerprint))):
        assert "a stated control may not work" in output
    assert not with_tests(snapshot, attack(fingerprint, 0)).evidence_issues


def test_result_without_a_finding_is_reported(vulnerable: dict[str, Any]) -> None:
    report = with_tests(Snapshot.model_validate(vulnerable), attack("0" * 32))
    assert report.evidence_issues == (f"No finding matches the tested fingerprint {'0' * 32}.",)


def scan(*options: str) -> tuple[int, str, str]:
    result = CliRunner().invoke(app, ["scan", str(EXAMPLES / "vulnerable.json"), *options])
    return result.exit_code, result.stdout, result.stderr


def test_recorded_example_matches_both_paths() -> None:
    evidence = str(EXAMPLES / "evidence.json")
    code, output, _ = scan("--evidence", evidence, "-f", "json", "--fail-on", "high")
    report = json.loads(output)
    tested = {item["rule_id"]: item["evidence"] for item in report["findings"] if item["evidence"]}
    assert code == 1
    assert report["evidence_issues"] == []
    assert tested.keys() == {
        "untrusted_input_to_business_write",
        "untrusted_input_to_external_channel",
    }
    assert {test["state"] for tests in tested.values() for test in tests} == {"validated"}


@pytest.mark.parametrize("content", [None, "not json", '{"secret": "do-not-print"}'])
def test_unreadable_evidence_exits_with_2(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "evidence.json"
    if content is not None:
        path.write_text(content)
    code, output, error = scan("--evidence", str(path))
    assert (code, output) == (2, "")
    assert "error:" in error
    assert "do-not-print" not in error
