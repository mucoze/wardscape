"""Accepted risks (docs/specs/accepted-risks.md, ADR 0009): matching, expiry and the file format."""

from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from wardscape.accept import apply_acceptances
from wardscape.collectors.acceptance import load_acceptances
from wardscape.collectors.base import CollectionError
from wardscape.collectors.fixture import FixtureCollector
from wardscape.engine import Report, analyze
from wardscape.model.acceptance import Acceptance
from wardscape.model.finding import Severity, Status

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
TODAY = date(2026, 6, 15)
# From the pin in tests/unit/test_fingerprints.py: a medium failure of the vulnerable example.
LOGGING = "46985a870711215e6b1f61a097b07332"


@pytest.fixture(scope="module")
def vulnerable() -> Report:
    return analyze(FixtureCollector(EXAMPLES / "vulnerable.json").collect())


def entry(fingerprint: str, expires: date) -> Acceptance:
    return Acceptance(fingerprint=fingerprint, owner="team", reason="tracked", expires=expires)


def test_a_match_keeps_status_and_severity_and_ignores_the_failure_for_the_threshold(
    vulnerable: Report,
) -> None:
    failing = vulnerable.with_status(Status.FAIL)
    every_failure = tuple(entry(item.fingerprint, TODAY) for item in failing)
    result = apply_acceptances(vulnerable, every_failure, TODAY)
    assert vulnerable.fails_at(Severity.LOW)
    assert not result.fails_at(Severity.LOW)
    assert [(i.status, i.severity, i.fingerprint) for i in result.with_status(Status.FAIL)] == [
        (i.status, i.severity, i.fingerprint) for i in failing
    ]
    assert len(result.accepted) == len(failing)


def test_one_acceptance_leaves_the_other_failures_counting(vulnerable: Report) -> None:
    result = apply_acceptances(vulnerable, (entry(LOGGING, TODAY),), TODAY)
    (accepted,) = result.accepted
    assert accepted.fingerprint == LOGGING
    assert result.fails_at(Severity.CRITICAL)


@pytest.mark.parametrize(
    ("days_until_expiry", "accepted"),
    [(1, True), (0, True), (-1, False)],
)
def test_an_entry_is_valid_through_its_expiry_date(
    vulnerable: Report, days_until_expiry: int, accepted: bool
) -> None:
    item = entry(LOGGING, TODAY + timedelta(days=days_until_expiry))
    result = apply_acceptances(vulnerable, (item,), TODAY)
    assert bool(result.accepted) is accepted
    assert result.expired_acceptances == (() if accepted else (item,))
    assert result.unmatched_acceptances == ()


def test_an_expired_entry_makes_its_failure_count_again(vulnerable: Report) -> None:
    only_medium_open = [
        entry(i.fingerprint, TODAY)
        for i in vulnerable.with_status(Status.FAIL)
        if i.severity is not Severity.MEDIUM
    ]
    kept = apply_acceptances(vulnerable, tuple(only_medium_open), TODAY)
    assert kept.fails_at(Severity.MEDIUM)
    assert not kept.fails_at(Severity.HIGH)
    expired = [entry(LOGGING, TODAY - timedelta(days=1)), *only_medium_open]
    assert apply_acceptances(vulnerable, tuple(expired), TODAY).fails_at(Severity.LOW)


def test_entries_that_match_no_failure_are_listed_as_unmatched() -> None:
    hardened = analyze(FixtureCollector(EXAMPLES / "hardened.json").collect())
    passing = hardened.with_status(Status.PASS)[0].fingerprint
    unknown_hash = entry("0" * 32, TODAY)
    for_a_pass = entry(passing, TODAY)
    result = apply_acceptances(hardened, (unknown_hash, for_a_pass), TODAY)
    assert result.unmatched_acceptances == (unknown_hash, for_a_pass)
    assert result.accepted == ()


def write(path: Path, content: str) -> Path:
    path.write_text(content)
    return path


VALID = (
    f"version: 1\naccepted:\n  - fingerprint: {LOGGING}\n"
    "    owner: o\n    reason: r\n    expires: 2026-06-15\n"
)


def test_a_valid_file_is_read(tmp_path: Path) -> None:
    (item,) = load_acceptances(write(tmp_path / "a.yaml", VALID))
    assert (item.fingerprint, item.owner, item.reason, item.expires) == (LOGGING, "o", "r", TODAY)


CANARY = "CANARY-9f3a"
MALFORMED: dict[str, str] = {
    "not a mapping": f"- {CANARY}\n",
    "wrong version": f"version: {CANARY}\naccepted: []\n",
    "extra key": f"version: 1\naccepted: []\n{CANARY}: x\n",
    "bad fingerprint": VALID.replace(LOGGING, CANARY),
    "unquoted number": VALID.replace(LOGGING, "1" * 32),
    "bad date": VALID.replace("2026-06-15", CANARY),
    "empty owner": VALID.replace("owner: o", 'owner: ""'),
    "extra entry key": VALID + f"    {CANARY}: x\n",
    "missing reason": VALID.replace("    reason: r\n", ""),
    "duplicate fingerprint": VALID
    + VALID.split("accepted:\n")[1].replace("owner: o", f"owner: {CANARY}"),
    "duplicate key": f"version: 1\nversion: 1\naccepted: []\n# {CANARY}\n",
    "unparsable": f"version: [{CANARY}\n",
    "alias": f"version: 1\naccepted: &{CANARY} []\nother: *{CANARY}\n",
}


@pytest.mark.parametrize("name", MALFORMED)
def test_a_malformed_file_is_rejected_without_repeating_its_values(
    tmp_path: Path, name: str
) -> None:
    with pytest.raises(CollectionError) as error:
        load_acceptances(write(tmp_path / "a.yaml", MALFORMED[name]))
    assert CANARY not in str(error.value)
    assert LOGGING not in str(error.value)


def test_an_unreadable_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CollectionError, match="cannot read"):
        load_acceptances(tmp_path / "missing.yaml")


def test_an_oversized_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CollectionError, match="larger than 1 MB"):
        load_acceptances(write(tmp_path / "a.yaml", "# " + "x" * 1_000_000 + "\n"))


def test_too_many_entries_are_rejected(tmp_path: Path) -> None:
    lines = ["version: 1", "accepted:"]
    for number in range(1001):
        lines += [f"  - {{fingerprint: '{number:032x}', owner: o, reason: r, expires: 2026-06-15}}"]
    with pytest.raises(CollectionError, match="more than 1000"):
        load_acceptances(write(tmp_path / "a.yaml", "\n".join(lines)))


def test_acceptance_never_changes_a_fingerprint(vulnerable: Report) -> None:
    every_failure = tuple(entry(i.fingerprint, TODAY) for i in vulnerable.with_status(Status.FAIL))
    result: Any = apply_acceptances(vulnerable, every_failure, TODAY)
    assert [i.fingerprint for i in result.findings] == [i.fingerprint for i in vulnerable.findings]
