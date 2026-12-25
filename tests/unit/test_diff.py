from typing import Any

from wardscape.diff import Diff, compare
from wardscape.engine import analyze
from wardscape.model.finding import Severity
from wardscape.model.snapshot import Snapshot


def diff(before: dict[str, Any], after: dict[str, Any]) -> Diff:
    return compare(*(analyze(Snapshot.model_validate(item)) for item in (before, after)))


def test_hardening_resolves_everything(
    vulnerable: dict[str, Any], hardened: dict[str, Any]
) -> None:
    changes = diff(vulnerable, hardened)
    assert len(changes.resolved) == 19
    assert not (changes.introduced or changes.unchanged or changes.no_longer_present)
    assert not changes.introduces_at(Severity.LOW)


def test_regression_is_introduced(vulnerable: dict[str, Any], hardened: dict[str, Any]) -> None:
    changes = diff(hardened, vulnerable)
    assert len(changes.introduced) == 19
    assert changes.introduces_at(Severity.CRITICAL)


def test_missing_information_is_not_a_resolution(vulnerable: dict[str, Any]) -> None:
    after = {**vulnerable, "nodes": [dict(node) for node in vulnerable["nodes"]]}
    for node in after["nodes"]:
        node.pop("audit_logging", None)
    changes = diff(vulnerable, after)
    assert len(changes.now_unknown) == 2
    assert changes.resolved == ()


def test_removed_resources_are_not_a_resolution(vulnerable: dict[str, Any]) -> None:
    changes = diff(vulnerable, {**vulnerable, "nodes": [], "edges": []})
    assert len(changes.no_longer_present) == 19
    assert changes.resolved == ()
