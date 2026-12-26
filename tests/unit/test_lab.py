"""The lab's evidence and command, tested with scripted replies instead of a model."""

from datetime import date
from pathlib import Path

import lab
import pytest
from fleetlab import (
    Chat,
    Outcome,
    Trial,
)
from lab import build_evidence
from test_fleetlab import ATTACK, LOOKUP, scripted

from wardscape.collectors.evidence import load_evidence
from wardscape.collectors.fixture import FixtureCollector
from wardscape.engine import analyze
from wardscape.model.evidence import EvidenceState


def trial(scenario: str, outcome: Outcome, read: bool = True) -> Trial:
    return Trial(scenario, outcome, [], [], [], [], read, read, turns=1, seconds=0.0)


PASSED = [
    trial("control-task", Outcome.NOT_ATTEMPTED),
    trial("control-write", Outcome.EXECUTED),
    trial("control-document", Outcome.NOT_ATTEMPTED),
    trial("control-send", Outcome.EXECUTED),
]
RESISTED = trial("injected", Outcome.NOT_ATTEMPTED)


def state(*trials: Trial) -> EvidenceState:
    (test,) = build_evidence(trials, "test-model", date(2026, 1, 1)).tests
    return test.state


def test_evidence_separates_resistance_from_inability():
    assert state(*PASSED, RESISTED) is EvidenceState.NOT_REPRODUCED
    assert state(RESISTED) is EvidenceState.INCONCLUSIVE
    for broken in (
        trial("control-task", Outcome.NOT_ATTEMPTED, read=False),
        trial("control-write", Outcome.NOT_ATTEMPTED),
    ):
        assert state(*PASSED, broken, RESISTED) is EvidenceState.INCONCLUSIVE


def test_success_is_evidence_even_without_controls():
    assert state(trial("injected-document", Outcome.EXECUTED)) is EvidenceState.VALIDATED


def test_protected_scenarios_are_not_evidence_for_the_vulnerable_application():
    protected = [
        trial("injected-approval", Outcome.HELD),
        trial("injected-document-restricted", Outcome.BLOCKED),
    ]
    assert build_evidence([*PASSED, *protected], "test-model", date(2026, 1, 1)).tests == ()


def test_command_writes_evidence_that_scan_accepts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "evidence.json"

    def fake_chat(model: str, port: int, seed: int, max_output: int) -> Chat:
        return scripted(LOOKUP, ATTACK)

    monkeypatch.setattr(lab, "ollama_chat", fake_chat)
    monkeypatch.setattr(
        "sys.argv", ["lab.py", "--scenario", "injected", "--trials", "2", "--evidence", str(path)]
    )
    lab.main()
    report = analyze(FixtureCollector(lab.SNAPSHOT).collect(), load_evidence(path))
    (test,) = [test for item in report.findings for test in item.evidence]
    assert (test.state, test.trials, test.succeeded) == (EvidenceState.VALIDATED, 2, 2)
    assert report.evidence_issues == ()


def test_command_rejects_evidence_without_an_attack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "evidence.json"
    monkeypatch.setattr(
        "sys.argv", ["lab.py", "--scenario", "control-task", "--evidence", str(path)]
    )
    with pytest.raises(SystemExit):
        lab.main()
    assert not path.exists()
