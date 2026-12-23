"""Accepted risks through the command line (docs/specs/accepted-risks.md, ADR 0009)."""

import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from wardscape import cli
from wardscape.cli import app

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
VULNERABLE = str(EXAMPLES / "vulnerable.json")
HARDENED = str(EXAMPLES / "hardened.json")
runner = CliRunner()
LOGGING = "46985a870711215e6b1f61a097b07332"


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_today", lambda: date(2026, 6, 15))


def accept_file(tmp_path: Path, fingerprints: list[str], expires: str = "2026-06-15") -> str:
    entries = "".join(
        f"  - fingerprint: '{item}'\n    owner: platform <b>team</b>\n    reason: fix ships soon\n"
        f"    expires: {expires}\n"
        for item in fingerprints
    )
    path = tmp_path / "accepted.yaml"
    path.write_text(f"version: 1\naccepted:\n{entries}")
    return str(path)


def every_failure() -> list[str]:
    report = json.loads(runner.invoke(app, ["scan", VULNERABLE, "-f", "json"]).stdout)
    return [i["fingerprint"] for i in report["findings"] if i["status"] == "fail"]


def test_accepting_every_failure_passes_fail_on_and_lists_them(tmp_path: Path) -> None:
    path = accept_file(tmp_path, every_failure())
    result = runner.invoke(app, ["scan", VULNERABLE, "--fail-on", "low", "--accept", path])
    assert result.exit_code == 0, result.output
    assert f"Accepted: {len(every_failure())}" in result.stdout
    assert "Accepted by platform <b>team</b> until 2026-06-15: fix ships soon" in result.stdout


def test_accepting_one_failure_still_fails_on_the_others(tmp_path: Path) -> None:
    path = accept_file(tmp_path, [LOGGING])
    result = runner.invoke(app, ["scan", VULNERABLE, "--fail-on", "critical", "--accept", path])
    assert result.exit_code == 1


def test_the_day_after_expiry_the_failure_trips_fail_on_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = accept_file(tmp_path, every_failure())
    arguments = ["scan", VULNERABLE, "--fail-on", "low", "--accept", path]
    assert runner.invoke(app, arguments).exit_code == 0
    monkeypatch.setattr(cli, "_today", lambda: date(2026, 6, 16))
    result = runner.invoke(app, arguments)
    assert result.exit_code == 1
    assert "ACCEPTED-RISK EXPIRED" in result.stdout


def test_an_unmatched_entry_is_reported_and_does_not_change_the_exit_code(tmp_path: Path) -> None:
    path = accept_file(tmp_path, ["0" * 32])
    result = runner.invoke(app, ["scan", HARDENED, "--fail-on", "low", "--accept", path])
    assert result.exit_code == 0
    assert "ACCEPTED-RISK UNMATCHED" in result.stdout


def test_json_carries_the_acceptance_and_keeps_status_and_severity(tmp_path: Path) -> None:
    path = accept_file(tmp_path, [LOGGING, "0" * 32])
    report = json.loads(
        runner.invoke(app, ["scan", VULNERABLE, "-f", "json", "--accept", path]).stdout
    )
    (item,) = [i for i in report["findings"] if i["acceptance"]]
    assert (item["status"], item["severity"], item["acceptance"]["owner"]) == (
        "fail",
        "medium",
        "platform <b>team</b>",
    )
    assert [i["fingerprint"] for i in report["unmatched_acceptances"]] == ["0" * 32]
    assert report["acceptances_read"] == 2


def test_sarif_suppresses_the_accepted_result_with_a_justification(tmp_path: Path) -> None:
    path = accept_file(tmp_path, [LOGGING])
    output = runner.invoke(app, ["scan", VULNERABLE, "-f", "sarif", "--accept", path]).stdout
    results = {
        r["partialFingerprints"]["wardscape/v1"]: r
        for r in json.loads(output)["runs"][0]["results"]
    }
    assert results[LOGGING]["suppressions"] == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": "Accepted by platform <b>team</b> until 2026-06-15: fix ships soon",
            "properties": {"owner": "platform <b>team</b>", "expires": "2026-06-15"},
        }
    ]
    assert results[LOGGING]["level"] == "warning"
    others = [r for fingerprint, r in results.items() if fingerprint != LOGGING]
    assert others and all(r["suppressions"] == [] for r in others)


def test_html_escapes_owner_and_reason(tmp_path: Path) -> None:
    path = tmp_path / "accepted.yaml"
    path.write_text(
        f"version: 1\naccepted:\n  - fingerprint: {LOGGING}\n"
        '    owner: <script>alert(1)</script>\n    reason: "x\\e[2J<img src=x>"\n'
        "    expires: 2026-06-15\n"
    )
    html = runner.invoke(app, ["scan", VULNERABLE, "-f", "html", "--accept", str(path)]).stdout
    assert "<script>alert" not in html and "<img src=x>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "\x1b" not in html


def test_diff_ignores_an_accepted_introduced_failure(tmp_path: Path) -> None:
    arguments = ["diff", HARDENED, VULNERABLE, "--fail-on", "low"]
    assert runner.invoke(app, arguments).exit_code == 1
    path = accept_file(tmp_path, every_failure())
    result = runner.invoke(app, [*arguments, "--accept", path])
    assert result.exit_code == 0
    assert "that are accepted" in result.stdout
    assert f"Accepted: {len(every_failure())}" in result.stdout.splitlines()[-1]


def test_diff_fails_again_when_the_entry_expired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = accept_file(tmp_path, every_failure())
    monkeypatch.setattr(cli, "_today", lambda: date(2026, 6, 16))
    result = runner.invoke(
        app, ["diff", HARDENED, VULNERABLE, "--fail-on", "low", "--accept", path]
    )
    assert result.exit_code == 1


@pytest.mark.parametrize("command", ["scan", "diff"])
def test_a_malformed_file_exits_with_2_and_repeats_no_value(tmp_path: Path, command: str) -> None:
    path = tmp_path / "accepted.yaml"
    path.write_text("version: 1\naccepted:\n  - fingerprint: SECRET-VALUE\n")
    files = [VULNERABLE] if command == "scan" else [HARDENED, VULNERABLE]
    result = runner.invoke(app, [command, *files, "--accept", str(path)])
    assert result.exit_code == 2
    assert "error:" in result.stderr and "SECRET-VALUE" not in result.stderr
    assert result.stdout == ""


def test_a_missing_file_exits_with_2() -> None:
    result = runner.invoke(app, ["scan", VULNERABLE, "--accept", "missing.yaml"])
    assert result.exit_code == 2
