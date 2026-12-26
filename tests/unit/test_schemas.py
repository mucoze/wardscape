"""Published schemas match what `wardscape schema` prints and carry the format version.

Intent: the report and diff formats are public (docs/specs/report-schema.md).
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from wardscape.cli import app

ROOT = Path(__file__).parents[2]
EXAMPLES = ROOT / "examples" / "fleet-finance"
VULNERABLE = str(EXAMPLES / "vulnerable.json")
HARDENED = str(EXAMPLES / "hardened.json")


def run(*arguments: str) -> str:
    result = CliRunner().invoke(app, list(arguments))
    return result.stdout


@pytest.mark.parametrize("kind", ["snapshot", "report", "diff", "history", "rules", "policy"])
def test_committed_schema_matches_regenerated_output(kind: str) -> None:
    committed = (ROOT / "schemas" / f"{kind}.schema.json").read_text()
    assert run("schema", kind) == committed


def test_schema_without_argument_still_prints_the_snapshot_schema() -> None:
    assert run("schema") == run("schema", "snapshot")


@pytest.mark.parametrize("kind", ["report", "diff"])
def test_output_schemas_require_their_version(kind: str) -> None:
    assert "report_version" in json.loads(run("schema", kind))["required"]


def test_diff_output_carries_the_report_version() -> None:
    changes = json.loads(run("diff", VULNERABLE, HARDENED, "-f", "json"))
    report = json.loads(run("scan", HARDENED, "-f", "json"))
    assert changes["report_version"] == report["report_version"] == "0.5"


@pytest.mark.parametrize("kind", ["report", "diff"])
def test_output_schemas_allow_keys_they_do_not_list(kind: str) -> None:
    assert '"additionalProperties": false' not in run("schema", kind)
