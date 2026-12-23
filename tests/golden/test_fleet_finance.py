"""Compare full reports with reviewed output.

After an intended change, regenerate the files with:
    uv run wardscape scan examples/fleet-finance/<name>.json -f json > tests/golden/<name>.json
"""

import json
from pathlib import Path

import pytest

from wardscape.collectors.fixture import FixtureCollector
from wardscape.engine import analyze

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"


@pytest.mark.parametrize("name", ["vulnerable", "hardened"])
def test_report_matches_golden_file(name: str) -> None:
    report = analyze(FixtureCollector(EXAMPLES / f"{name}.json").collect())
    actual = report.model_dump(mode="json")
    expected = json.loads(Path(__file__).with_name(f"{name}.json").read_text())
    # The version changes with every release and says nothing about the analysis.
    actual.pop("tool_version")
    expected.pop("tool_version")
    assert actual == expected
