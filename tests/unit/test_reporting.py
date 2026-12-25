import json
from pathlib import Path
from typing import Any

import pytest

from wardscape.checks.registry import load_rules
from wardscape.engine import Report, analyze
from wardscape.model.snapshot import Snapshot
from wardscape.reporting.html import render_html
from wardscape.reporting.sarif import render_sarif
from wardscape.reporting.text import render_text


def run(data: dict[str, Any]) -> Report:
    return analyze(Snapshot.model_validate(data))


def sarif_run(data: dict[str, Any], path: Path = Path("app.yaml")) -> dict[str, Any]:
    return json.loads(render_sarif(run(data), load_rules(), path))["runs"][0]


def test_sarif_lists_failures_with_stable_fingerprints(
    vulnerable: dict[str, Any], reviewed_vulnerable_findings: list[dict[str, Any]]
) -> None:
    results = sarif_run(vulnerable)["results"]
    listed = [(item["kind"], item["partialFingerprints"]["wardscape/v1"]) for item in results]
    kinds = {"fail": "fail", "unknown": "open"}
    assert sorted(listed) == sorted(
        (kinds[item["status"]], item["fingerprint"])
        for item in reviewed_vulnerable_findings
        if item["status"] in kinds
    )
    assert {item["level"] for item in results if item["kind"] == "fail"} == {"error", "warning"}


def test_sarif_marks_undecided_rules_as_open(hardened: dict[str, Any]) -> None:
    del next(node for node in hardened["nodes"] if node["kind"] == "agent")["audit_logging"]
    (result,) = sarif_run(hardened)["results"]
    assert (result["kind"], result["level"]) == ("open", "none")


def test_sarif_rule_indexes_match(vulnerable: dict[str, Any]) -> None:
    run_data = sarif_run(vulnerable)
    rules = run_data["tool"]["driver"]["rules"]
    assert all(rules[item["ruleIndex"]]["id"] == item["ruleId"] for item in run_data["results"])


def test_sarif_location_does_not_reveal_outside_directories(
    vulnerable: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inside = tmp_path / "work"
    inside.mkdir()
    monkeypatch.chdir(inside)

    def uri(path: Path) -> str:
        location = sarif_run(vulnerable, path)["results"][0]["locations"][0]
        return location["physicalLocation"]["artifactLocation"]["uri"]

    assert uri(inside / "docs" / "my app.yaml") == "docs/my%20app.yaml"
    assert uri(tmp_path / "secret-project" / "app.yaml") == "app.yaml"


def test_html_escapes_collected_text(vulnerable: dict[str, Any]) -> None:
    payload = "</title><script>alert(1)</script><img src=x onerror=alert(1)>\" onload='x'"
    vulnerable["source"] = payload
    vulnerable["gaps"] = [{"scope": payload, "reason": payload}]
    for node in vulnerable["nodes"]:
        node["name"] = payload
    html = render_html(run(vulnerable))
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_html_renders_each_finding_as_an_article(
    vulnerable: dict[str, Any], reviewed_vulnerable_findings: list[dict[str, Any]]
) -> None:
    html = render_html(run(vulnerable))
    assert html.count("<article>") == len(reviewed_vulnerable_findings)
    assert "&lt;" not in html


def test_html_does_not_load_anything(vulnerable: dict[str, Any]) -> None:
    html = render_html(run(vulnerable))
    assert "default-src 'none'" in html
    assert not any(token in html for token in ("src=", "href=", "url(", "@import"))


def test_html_explains_an_empty_result(hardened: dict[str, Any]) -> None:
    html = render_html(run({**hardened, "nodes": [], "edges": []}))
    assert "not evidence of safety" in html


# Intent: Part: say when paths are unjudged. A gap that hides an agent's inputs, tools, or what
# its tool writes or sends is said in every format, and never changes a result.
def _with_gap(data: dict[str, Any], scope: str) -> dict[str, Any]:
    return {**data, "gaps": [*data.get("gaps", []), {"scope": scope, "reason": "not read"}]}


def _agent_id(data: dict[str, Any]) -> str:
    return next(node["id"] for node in data["nodes"] if node["kind"] == "agent")


def _written_tool(data: dict[str, Any]) -> tuple[str, str]:
    edge = next(item for item in data["edges"] if item["kind"] == "writes")
    agent = next(
        item["source"]
        for item in data["edges"]
        if item["kind"] == "can_invoke" and item["target"] == edge["source"]
    )
    return agent, edge["source"]


@pytest.mark.parametrize("field", ["inputs", "tools"])
def test_a_gap_in_an_agent_is_said_in_every_format(hardened: dict[str, Any], field: str) -> None:
    agent = _agent_id(hardened)
    data = _with_gap(hardened, f"{agent}.{field}")
    report = run(data)
    assert report.path_unjudged_agents == (agent,)
    for output in (render_text(report), render_html(report)):
        assert "could not judge 1 agent" in output
        assert "No route was judged for them" in output
        assert "--fail-on-unknown" in output
    assert json.loads(report.model_dump_json())["path_unjudged_agents"] == [agent]
    (notice,) = [
        item["message"]["text"]
        for item in sarif_run(data)["invocations"][0]["toolExecutionNotifications"]
    ]
    assert "could not judge 1 agent" in notice


@pytest.mark.parametrize("field", ["writes", "sends_to"])
def test_a_gap_in_what_a_tool_writes_or_sends_names_its_callers(
    vulnerable: dict[str, Any], field: str
) -> None:
    agent, tool = _written_tool(vulnerable)
    report = run(_with_gap(vulnerable, f"{tool}.{field}"))
    assert report.path_unjudged_agents == (agent,)


def test_a_complete_snapshot_gets_no_notice(hardened: dict[str, Any]) -> None:
    report = run(hardened)
    assert report.path_unjudged_agents == ()
    assert "could not judge" not in render_text(report)
    assert "could not judge" not in render_html(report)
    assert "invocations" not in sarif_run(hardened)


def test_the_notice_changes_no_status_or_fingerprint(hardened: dict[str, Any]) -> None:
    before = run(hardened)
    after = run(_with_gap(hardened, f"{_agent_id(hardened)}.inputs"))
    assert [(f.rule_id, f.status, f.severity, f.fingerprint) for f in after.findings] == [
        (f.rule_id, f.status, f.severity, f.fingerprint) for f in before.findings
    ]
