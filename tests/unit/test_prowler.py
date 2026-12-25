"""Prowler results shown next to findings. The fixture is written for this project.

Its fields follow the JSON-OCSF writer of Prowler (prowler/lib/outputs/ocsf/ocsf.py). No Prowler
text is copied; titles here are made up.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from wardscape.cli import app
from wardscape.collectors.base import CollectionError
from wardscape.collectors.prowler import MAX_BYTES, load_prowler
from wardscape.engine import analyze
from wardscape.external import node_for
from wardscape.model.external import ExternalStatus
from wardscape.model.snapshot import Snapshot
from wardscape.reporting.html import render_html
from wardscape.reporting.text import render_text

ACCOUNT = "123456789012"
CANARY = "CANARY-31b9"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/service/credit-agents"
AGENT = f"arn:aws:bedrock:eu-central-1:{ACCOUNT}:agent/AGENT00001"
BASE = f"arn:aws:bedrock:eu-central-1:{ACCOUNT}:knowledge-base/KB00000001"
BUCKET = "arn:aws:s3:::contracts-bucket"
runner = CliRunner()


def snapshot() -> Snapshot:
    """Two agents that share a role, as the account collector would name them."""
    observed = {"provenance": "observed"}
    return Snapshot.model_validate(
        {
            "schema_version": "0.8",
            "collected_at": datetime(2026, 1, 1, tzinfo=UTC),
            "source": "bedrock:eu-central-1",
            "nodes": [
                {
                    "id": "agent/eu-central-1/AGENT00001",
                    "kind": "agent",
                    "name": "credit",
                    **observed,
                },
                {
                    "id": "agent/eu-central-1/AGENT00002",
                    "kind": "agent",
                    "name": "report",
                    **observed,
                },
                {"id": "identity/credit-agents", "kind": "identity", "name": "credit-agents"}
                | observed,
                {"id": "index/eu-central-1/KB00000001", "kind": "knowledge_source", "name": "docs"}
                | observed,
                {"id": "store/contracts-bucket", "kind": "data_store", "name": "bucket"} | observed,
            ],
            "edges": [
                {
                    "source": "agent/eu-central-1/AGENT00001",
                    "target": "identity/credit-agents",
                    "kind": "runs_as",
                }
                | observed,
                {
                    "source": "agent/eu-central-1/AGENT00002",
                    "target": "identity/credit-agents",
                    "kind": "runs_as",
                }
                | observed,
            ],
        }
    )


def finding(
    check: str, status: str, uid: str, severity: str = "High", muted: bool = False
) -> dict[str, Any]:
    """One detection finding with the fields that Prowler writes, and canaries where it may
    repeat values of the resource."""
    return {
        "message": CANARY,
        "metadata": {"event_code": check, "product": {"name": "Prowler", "version": "5.0.0"}},
        "severity_id": 4,
        "severity": severity,
        "status": "Suppressed" if muted else "New",
        "status_code": status,
        "status_detail": CANARY,
        "finding_info": {"uid": f"prowler-{check}", "title": f"Title of {check}", "desc": CANARY},
        "resources": [
            {
                "uid": uid,
                "name": CANARY,
                "type": "Other",
                "region": "eu-central-1",
                "labels": [CANARY],
                "data": {"details": CANARY, "metadata": {"value": CANARY}},
            }
        ],
        "cloud": {"account": {"uid": ACCOUNT, "name": CANARY}, "provider": "aws"},
        "remediation": {"desc": CANARY, "references": [CANARY]},
        "unmapped": {"notes": CANARY},
    }


RESULTS = [
    finding("role_not_shared", "FAIL", ROLE),
    finding("agent_guardrail", "MANUAL", AGENT, severity="Medium"),
    finding("knowledge_base_encrypted", "PASS", BASE),
    finding("bucket_public", "FAIL", BUCKET, muted=True),
    finding("function_secrets", "FAIL", f"arn:aws:lambda:eu-central-1:{ACCOUNT}:function:x"),
]


def write(tmp_path: Path, content: Any, name: str = "prowler.ocsf.json") -> Path:
    path = tmp_path / name
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def report(tmp_path: Path) -> Any:
    return analyze(snapshot(), external=load_prowler(write(tmp_path, RESULTS)))


@pytest.mark.parametrize(
    ("uid", "node"),
    [
        (AGENT, "agent/eu-central-1/AGENT00001"),
        (BASE, "index/eu-central-1/KB00000001"),
        (ROLE, "identity/credit-agents"),
        (BUCKET, "store/contracts-bucket"),
        (f"{BUCKET}/some/key", "store/contracts-bucket"),
        (f"arn:aws:lambda:eu-central-1:{ACCOUNT}:function:x", None),
        (f"arn:aws:bedrock:eu-central-1:{ACCOUNT}:guardrail/abc", None),
        (f"arn:aws:iam::{ACCOUNT}:user/someone", None),
        ("contracts-bucket", None),
    ],
)
def test_arns_match_the_ids_of_the_account_collector(uid: str, node: str | None) -> None:
    assert node_for(uid) == node


def test_only_identifiers_statuses_and_titles_are_kept(tmp_path: Path) -> None:
    results = load_prowler(write(tmp_path, RESULTS))
    first = results[0]
    assert (first.check_id, first.status, first.severity, first.muted) == (
        "role_not_shared",
        ExternalStatus.FAIL,
        "high",
        False,
    )
    assert first.title == "Title of role_not_shared"
    assert results[3].muted is True
    assert CANARY not in "".join(result.model_dump_json() for result in results)


def test_results_are_attached_to_resources_of_the_snapshot(tmp_path: Path) -> None:
    analyzed = report(tmp_path)
    attached = {(item.node_id, item.check_id) for item in analyzed.external_findings}
    assert attached == {
        ("identity/credit-agents", "role_not_shared"),
        ("agent/eu-central-1/AGENT00001", "agent_guardrail"),
        ("index/eu-central-1/KB00000001", "knowledge_base_encrypted"),
        ("store/contracts-bucket", "bucket_public"),
    }
    assert analyzed.external_read == 5
    assert analyzed.external_unmatched == 1


def test_results_never_change_findings(tmp_path: Path) -> None:
    analyzed = report(tmp_path)
    plain = analyze(snapshot())
    assert analyzed.findings == plain.findings
    assert analyzed.break_points == plain.break_points


def test_text_lists_failures_under_findings_and_counts_the_rest(tmp_path: Path) -> None:
    text = render_text(report(tmp_path))
    shared = text[text.index("Each agent must have its own identity") :]
    assert "  Prowler: FAIL high role_not_shared on identity/credit-agents" in shared
    assert "PROWLER  MANUAL medium agent_guardrail on agent/eu-central-1/AGENT00001" in text
    assert "knowledge_base_encrypted" not in text
    assert "bucket_public" not in text
    assert "Prowler results: 5 read, 4 on resources of this snapshot, 1 on other" in text


def test_dropped_fields_and_account_ids_appear_in_no_output(tmp_path: Path) -> None:
    analyzed = report(tmp_path)
    for output in (render_text(analyzed), render_html(analyzed), analyzed.model_dump_json()):
        assert CANARY not in output
        assert ACCOUNT not in output


def test_html_lists_failures(tmp_path: Path) -> None:
    html = render_html(report(tmp_path))
    assert "<h2>Prowler results</h2>" in html
    assert "<strong>Prowler:</strong> FAIL high role_not_shared" in html
    assert "knowledge_base_encrypted" not in html


def test_without_results_the_report_says_nothing_about_prowler() -> None:
    analyzed = analyze(snapshot())
    assert "Prowler" not in render_text(analyzed)
    assert "Prowler" not in render_html(analyzed)


# The command line


def test_scan_with_prowler_keeps_the_exit_code(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_text(snapshot().model_dump_json())
    results = write(tmp_path, RESULTS)
    options = ["--fail-on", "medium"]
    plain = runner.invoke(app, ["scan", str(path), *options])
    combined = runner.invoke(app, ["scan", str(path), *options, "--prowler", str(results)])
    assert plain.exit_code == combined.exit_code == 1
    assert "role_not_shared" in combined.stdout


def test_prowler_option_can_be_repeated(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_text(snapshot().model_dump_json())
    first = write(tmp_path, RESULTS[:1], "first.json")
    second = write(tmp_path, RESULTS[1:2], "second.json")
    result = runner.invoke(
        app, ["scan", str(path), "-f", "json", "--prowler", str(first), "--prowler", str(second)]
    )
    assert json.loads(result.stdout)["external_read"] == 2


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ({"findings": []}, "must be a list of findings"),
        ([{"status_code": "FAIL"}], "finding 0: metadata.event_code is missing"),
        ([{"metadata": {"event_code": "x"}, "status_code": CANARY}], "finding 0: status_code"),
        ('[{"status_code": "FAIL", "status_code": "PASS"}]', "duplicate key"),
        ("[{", "line 1"),
    ],
)
def test_malformed_files_are_rejected_without_their_values(
    tmp_path: Path, content: Any, message: str
) -> None:
    with pytest.raises(CollectionError) as error:
        load_prowler(write(tmp_path, content))
    assert message in str(error.value)
    assert CANARY not in str(error.value)


def test_large_files_are_rejected(tmp_path: Path) -> None:
    path = write(tmp_path, "[]" + " " * MAX_BYTES)
    with pytest.raises(CollectionError, match="larger than 100 MB"):
        load_prowler(path)


def test_unreadable_prowler_file_exits_with_2(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_text(snapshot().model_dump_json())
    result = runner.invoke(app, ["scan", str(path), "--prowler", str(tmp_path / "missing.json")])
    assert result.exit_code == 2
    assert "error:" in result.stderr
