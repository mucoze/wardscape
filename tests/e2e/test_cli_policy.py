"""The organization policy through the command line (docs/specs/policy-and-custom-rules.md)."""

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from wardscape import cli
from wardscape.cli import app

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
VULNERABLE = str(EXAMPLES / "vulnerable.json")
HARDENED = str(EXAMPLES / "hardened.json")
RULES = EXAMPLES / "custom-rules.yaml"
runner = CliRunner()
# From tests/unit/test_fingerprints.py: a medium failure of the vulnerable example.
LOGGING = "46985a870711215e6b1f61a097b07332"
LOGGING_RULE = "agent_without_audit_logging"
CANARY = "CANARY-91c2"


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_today", lambda: date(2026, 6, 15))


def write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def accepted(tmp_path: Path, expires: str) -> str:
    return write(
        tmp_path,
        "accepted.yaml",
        f"version: 1\naccepted:\n  - fingerprint: '{LOGGING}'\n    owner: team\n"
        f"    reason: tracked\n    expires: {expires}\n",
    )


def scan(*arguments: str) -> Any:
    return runner.invoke(app, ["scan", VULNERABLE, "-f", "json", *arguments])


def test_the_policy_threshold_applies_when_the_command_line_has_none(tmp_path: Path) -> None:
    policy = write(tmp_path, "policy.yaml", "version: 1\nfail_on: low\n")
    assert scan().exit_code == 0
    assert scan("--policy", policy).exit_code == 1


def only_a_medium_failure(tmp_path: Path) -> list[str]:
    """The hardened example with unlogged writing tools: its one failure is medium."""
    document = json.loads((EXAMPLES / "hardened.json").read_text())
    for node in document["nodes"]:
        if node["kind"] == "tool":
            node["call_logging"] = False
    path = write(tmp_path, "unlogged.json", json.dumps(document))
    return ["scan", path, "--rules", str(RULES)]


def test_a_looser_command_line_threshold_cannot_loosen_the_policy(tmp_path: Path) -> None:
    policy = write(tmp_path, "policy.yaml", "version: 1\nfail_on: medium\n")
    command = only_a_medium_failure(tmp_path)
    assert runner.invoke(app, [*command, "--fail-on", "critical"]).exit_code == 0
    assert (
        runner.invoke(app, [*command, "--fail-on", "critical", "--policy", policy]).exit_code == 1
    )


def test_a_stricter_command_line_threshold_still_applies(tmp_path: Path) -> None:
    policy = write(tmp_path, "policy.yaml", "version: 1\nfail_on: critical\n")
    command = only_a_medium_failure(tmp_path)
    assert runner.invoke(app, [*command, "--policy", policy]).exit_code == 0
    assert runner.invoke(app, [*command, "--policy", policy, "--fail-on", "low"]).exit_code == 1


def test_the_policy_makes_an_incomplete_analysis_fail(tmp_path: Path) -> None:
    policy = write(tmp_path, "policy.yaml", "version: 1\nfail_on_unknown: true\n")
    # The custom rule gives unknown for tools whose call_logging the example leaves unset.
    rules = ("--rules", str(RULES))
    assert scan(*rules, "--fail-on-unknown").exit_code == 1
    assert scan(*rules).exit_code == 0
    assert scan(*rules, "--policy", policy).exit_code == 1


def test_a_severity_floor_raises_a_failure_and_keeps_its_fingerprint(tmp_path: Path) -> None:
    policy = write(
        tmp_path, "policy.yaml", f"version: 1\nseverity_floor:\n  {LOGGING_RULE}: critical\n"
    )
    before = json.loads(scan().stdout)["findings"]
    after = json.loads(scan("--policy", policy).stdout)["findings"]
    raised = [i for i in after if i["rule_id"] == LOGGING_RULE and i["status"] == "fail"]
    assert raised
    assert all(
        i["severity"] == "critical" and i["policy"]["raised_from"] == "medium" for i in raised
    )
    assert {i["fingerprint"] for i in before} == {i["fingerprint"] for i in after}


def test_a_severity_floor_never_lowers(tmp_path: Path) -> None:
    policy = write(
        tmp_path, "policy.yaml", "version: 1\nseverity_floor:\n  agent_without_audit_logging: low\n"
    )
    before = json.loads(scan().stdout)["findings"]
    after = json.loads(scan("--policy", policy).stdout)["findings"]
    assert [i["severity"] for i in before] == [i["severity"] for i in after]
    assert all(i["policy"] is None for i in after)


def test_a_rule_that_policy_never_accepts_counts_again_and_is_listed(tmp_path: Path) -> None:
    policy = write(tmp_path, "policy.yaml", f"version: 1\nnever_accept: [{LOGGING_RULE}]\n")
    entries = ["--accept", accepted(tmp_path, "2026-06-15"), "--fail-on", "medium"]
    assert scan(*entries, "--policy", policy).exit_code == 1
    report = json.loads(scan(*entries[:2], "--policy", policy).stdout)
    assert [i["reason"] for i in report["refused_acceptances"]] == ["never accepted by policy"]
    assert not [i for i in report["findings"] if i["acceptance"]]


def test_an_acceptance_that_ends_too_late_is_refused_and_one_inside_the_limit_is_kept(
    tmp_path: Path,
) -> None:
    policy = write(tmp_path, "policy.yaml", "version: 1\nmax_acceptance_days: 90\n")
    # 2026-06-15 plus 90 days is 2026-09-13.
    late = json.loads(scan("--accept", accepted(tmp_path, "2026-09-14"), "--policy", policy).stdout)
    assert [i["reason"] for i in late["refused_acceptances"]] == [
        "expires later than the policy allows"
    ]
    inside = json.loads(
        scan("--accept", accepted(tmp_path, "2026-09-13"), "--policy", policy).stdout
    )
    assert inside["refused_acceptances"] == []
    assert len([i for i in inside["findings"] if i["acceptance"]]) == 1


def test_a_policy_lists_rule_files_relative_to_itself(tmp_path: Path) -> None:
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "logging.yaml").write_text(RULES.read_text())
    policy = write(tmp_path, "policy.yaml", "version: 1\nrules: [rules/logging.yaml]\n")
    report = json.loads(scan("--policy", policy).stdout)
    assert report["custom_rules_read"] == 1
    assert report["policy_read"] is True


def test_a_policy_may_floor_a_custom_rule(tmp_path: Path) -> None:
    (tmp_path / "logging.yaml").write_text(RULES.read_text())
    policy = write(
        tmp_path,
        "policy.yaml",
        "version: 1\nrules: [logging.yaml]\nnever_accept: [custom.writing_tool_without_call_log]\n",
    )
    assert scan("--policy", policy).exit_code == 0


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\n",
        "version: 1\nunknown_key: 1\n",
        f"version: 1\nfail_on: {CANARY}\n",
        f"version: 1\nseverity_floor:\n  {CANARY}: high\n",
        f"version: 1\nseverity_floor:\n  {LOGGING_RULE}: {CANARY}\n",
        f"version: 1\nnever_accept: [{CANARY}]\n",
        "version: 1\nmax_acceptance_days: 0\n",
        f"version: 1\nrules: [/etc/{CANARY}.yaml]\n",
        f"version: 1\nrules: [../{CANARY}.yaml]\n",
        "version: 1\nrules: [absent.yaml]\n",
        "version: 1\nfail_on: &a low\nfail_on_unknown: *a\n",
        "version: 1\nfail_on: low\nfail_on: high\n",
    ],
)
def test_a_bad_policy_exits_with_2_and_repeats_no_value(tmp_path: Path, text: str) -> None:
    result = CliRunner().invoke(
        app, ["scan", VULNERABLE, "--policy", write(tmp_path, "p.yaml", text)]
    )
    assert result.exit_code == 2
    assert result.stdout == ""
    assert CANARY not in result.output


def test_diff_uses_the_stricter_threshold(tmp_path: Path) -> None:
    def snapshot(name: str, logged: bool) -> str:
        document = json.loads((EXAMPLES / "vulnerable.json").read_text())
        for node in document["nodes"]:
            if node["kind"] == "tool":
                node["call_logging"] = logged
        return write(tmp_path, name, json.dumps(document))

    before, after = snapshot("before.json", True), snapshot("after.json", False)
    (tmp_path / "logging.yaml").write_text(RULES.read_text())
    policy = write(tmp_path, "policy.yaml", "version: 1\nfail_on: medium\nrules: [logging.yaml]\n")
    rules = ["--rules", str(RULES)]
    assert (
        runner.invoke(app, ["diff", before, after, *rules, "--fail-on", "critical"]).exit_code == 0
    )
    strict = runner.invoke(
        app, ["diff", before, after, "--fail-on", "critical", "--policy", policy]
    )
    assert strict.exit_code == 1


def test_text_output_says_when_the_policy_raised_a_severity(tmp_path: Path) -> None:
    policy = write(
        tmp_path, "policy.yaml", f"version: 1\nseverity_floor:\n  {LOGGING_RULE}: critical\n"
    )
    result = runner.invoke(app, ["scan", VULNERABLE, "--policy", policy])
    assert "Severity raised from medium by policy" in result.stdout


def test_schema_policy_prints_the_committed_schema() -> None:
    committed = (EXAMPLES.parents[1] / "schemas" / "policy.schema.json").read_text()
    assert runner.invoke(app, ["schema", "policy"]).stdout == committed
