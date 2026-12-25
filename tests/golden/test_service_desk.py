"""Compare the service desk reports with reviewed output.

After an intended change, review the difference and regenerate a file with:
    uv run wardscape scan examples/service-desk/<name>.yaml -f json \
        > tests/golden/service-desk-<name>.json
"""

import json
from pathlib import Path

import pytest

from wardscape.checks.registry import load_rules
from wardscape.collectors.manifest import ManifestCollector
from wardscape.engine import Report, analyze

EXAMPLES = Path(__file__).parents[2] / "examples" / "service-desk"


def scan(name: str) -> Report:
    return analyze(ManifestCollector(EXAMPLES / f"{name}.yaml").collect())


@pytest.mark.parametrize("name", ["vulnerable", "hardened"])
def test_report_matches_golden_file(name: str) -> None:
    actual = scan(name).model_dump(mode="json")
    expected = json.loads(Path(__file__).with_name(f"service-desk-{name}.json").read_text())
    # The version changes with every release and says nothing about the analysis.
    actual.pop("tool_version")
    expected.pop("tool_version")
    assert actual == expected


def test_every_registered_rule_gives_a_result_on_the_second_example() -> None:
    """Roadmap phase 1, Done: a second example application, an IT service desk, on which every rule
    reports."""
    answered = {finding.rule_id for finding in scan("vulnerable").findings}
    assert answered == {rule.metadata.id for rule in load_rules()}
