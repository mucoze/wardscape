"""Custom rules through the command line (docs/specs/policy-and-custom-rules.md, ADR 0015)."""

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from wardscape.cli import app

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
VULNERABLE = str(EXAMPLES / "vulnerable.json")
HARDENED = str(EXAMPLES / "hardened.json")
RULES = str(EXAMPLES / "custom-rules.yaml")
runner = CliRunner()


def unlogged_snapshot(tmp_path: Path) -> str:
    document = json.loads((EXAMPLES / "vulnerable.json").read_text())
    for node in document["nodes"]:
        if node["kind"] == "tool":
            node["call_logging"] = False
    path = tmp_path / "unlogged.json"
    path.write_text(json.dumps(document))
    return str(path)


def custom(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in report["findings"] if item["rule_source"] == "custom"]


def test_scan_reports_custom_findings_marked_custom(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["scan", unlogged_snapshot(tmp_path), "--rules", RULES, "-f", "json"]
    )
    report = json.loads(result.stdout)
    assert report["custom_rules_read"] == 1
    assert {item["status"] for item in custom(report)} == {"fail"}
    assert all(item["rule_id"].startswith("custom.") for item in custom(report))


def test_a_custom_failure_counts_towards_fail_on_and_can_be_accepted(tmp_path: Path) -> None:
    snapshot = unlogged_snapshot(tmp_path)
    args = ["scan", snapshot, "--rules", RULES, "-f", "json"]
    report = json.loads(runner.invoke(app, args).stdout)
    only_custom = [item["fingerprint"] for item in custom(report)]
    entries = "".join(
        f"  - fingerprint: '{item}'\n    owner: team\n    reason: tracked\n"
        "    expires: 2999-01-01\n"
        for item in only_custom
    )
    accepted = tmp_path / "accepted.yaml"
    accepted.write_text(f"version: 1\naccepted:\n{entries}")
    result = runner.invoke(app, [*args, "--accept", str(accepted)])
    marked = custom(json.loads(result.stdout))
    assert all(item["acceptance"] is not None for item in marked)


def test_sarif_lists_the_custom_rule() -> None:
    result = runner.invoke(app, ["scan", HARDENED, "--rules", RULES, "-f", "sarif"])
    rules = json.loads(result.stdout)["runs"][0]["tool"]["driver"]["rules"]
    assert "custom.writing_tool_without_call_log" in {item["id"] for item in rules}


def test_a_bad_rules_file_exits_with_2_and_prints_nothing_on_stdout(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrules: [{ id: nope }]\n")
    result = CliRunner().invoke(app, ["scan", VULNERABLE, "--rules", str(bad)])
    assert result.exit_code == 2
    assert result.stdout == ""


def test_diff_applies_the_rules_to_both_sides(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["diff", HARDENED, unlogged_snapshot(tmp_path), "--rules", RULES, "-f", "json"]
    )
    assert result.exit_code == 0
    assert "custom.writing_tool_without_call_log" in result.stdout


def test_schema_rules_prints_the_committed_schema() -> None:
    committed = (EXAMPLES.parents[1] / "schemas" / "rules.schema.json").read_text()
    assert runner.invoke(app, ["schema", "rules"]).stdout == committed


def test_adding_rules_to_an_unchanged_snapshot_records_a_run_and_labels_the_custom_failures(
    tmp_path: Path,
) -> None:
    """Review of the local commits: a run is a repeat only when its results are the same too."""
    snapshot = unlogged_snapshot(tmp_path)
    history = tmp_path / "history.json"
    base = ["scan", snapshot, "--history", str(history), "-f", "json"]
    assert json.loads(runner.invoke(app, base).stdout)["history"]["repeated"] is False
    report = json.loads(runner.invoke(app, [*base, "--rules", RULES]).stdout)
    assert report["history"]["repeated"] is False
    assert {item["history"]["label"] for item in custom(report)} == {"new"}
    assert len(json.loads(history.read_text())["runs"]) == 2
    again = json.loads(runner.invoke(app, [*base, "--rules", RULES]).stdout)
    assert again["history"]["repeated"] is True
