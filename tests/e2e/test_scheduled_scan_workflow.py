"""The weekly scan workflow and the Action's AWS inputs (docs/specs/scheduled-scan.md).

Intent: a job that receives AWS credentials names its trust settings in the file itself, uses no
stored AWS key, and pins every action it runs.
"""

import os
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "scheduled-scan"


def workflow() -> dict[str, Any]:
    loaded = yaml.safe_load((EXAMPLE / "scheduled-scan.yml").read_text())
    loaded["on"] = loaded.pop(True)  # YAML reads the key `on` as the boolean true
    return loaded  # type: ignore[no-any-return]


def steps() -> list[dict[str, Any]]:
    """The steps that use an action; the one that writes the AWS configuration runs a script."""
    return [s for s in workflow()["jobs"]["scan"]["steps"] if "uses" in s]


def test_workflow_runs_weekly_with_least_permissions_and_never_cancels_a_run() -> None:
    flow = workflow()
    assert flow["on"]["schedule"] == [{"cron": "0 5 * * 1"}, {"cron": "0 5 * * 4"}]
    assert "workflow_dispatch" in flow["on"]
    assert flow["permissions"] == {"contents": "read", "id-token": "write"}
    assert flow["concurrency"]["cancel-in-progress"] is False
    assert flow["jobs"]["scan"]["timeout-minutes"] == 15
    assert flow["jobs"]["scan"]["if"] == "github.event.schedule != '0 5 * * 4'"
    assert "environment" not in flow["jobs"]["scan"]


def test_workflow_signs_in_with_a_short_lived_role_and_stores_no_aws_key() -> None:
    sign_in = next(s for s in steps() if s["uses"].startswith("aws-actions/configure-aws"))
    assert sign_in["with"] == {
        "role-to-assume": "${{ secrets.WARDSCAPE_AWS_ROLE }}",
        "aws-region": "eu-north-1",
        "role-duration-seconds": 900,
        "role-skip-session-tagging": True,
    }
    assert not re.search(r"AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)|aws-access-key", str(workflow()))


def test_every_action_is_pinned_to_a_commit_or_to_the_placeholder_the_reader_replaces() -> None:
    for step in steps():
        ref = step["uses"].split("@")[1]
        assert re.fullmatch(r"[0-9a-f]{40}|WARDSCAPE_COMMIT", ref), step["uses"]
    checkout = next(s for s in steps() if s["uses"].startswith("actions/checkout"))
    assert checkout["with"]["persist-credentials"] is False


def test_history_is_restored_and_saved_under_the_run_id_and_no_artifact_is_uploaded() -> None:
    restore = next(s for s in steps() if s["uses"].startswith("actions/cache/restore"))
    save = next(s for s in steps() if s["uses"].startswith("actions/cache/save"))
    assert restore["with"]["path"] == save["with"]["path"] == "wardscape-history"
    assert save["with"]["key"] == "wardscape-history-${{ github.run_id }}"
    assert save["if"] == "always()"
    assert not any("upload-artifact" in s["uses"] for s in steps())


# Intent (docs/specs/scheduled-scan.md, Workflow): GitHub removes a cache entry unused for 7 days,
# so on Thursday a job without AWS access only restores the history, which marks it as used.
def test_thursday_job_only_restores_the_history_with_no_aws_access() -> None:
    job = workflow()["jobs"]["keep-history"]
    assert job["if"] == "github.event.schedule == '0 5 * * 4'"
    assert job["permissions"] == {"contents": "read"}
    assert len(job["steps"]) == 1
    restore = job["steps"][0]
    scan_restore = next(s for s in steps() if s["uses"].startswith("actions/cache/restore"))
    assert restore["uses"] == scan_restore["uses"]
    assert restore["with"] == scan_restore["with"]
    assert "secrets." not in str(job)


def test_action_is_called_with_the_profiles_the_config_step_wrote() -> None:
    call = next(s for s in steps() if s["uses"].startswith("mucoze/wardscape@"))
    assert call["uses"] == "mucoze/wardscape@WARDSCAPE_COMMIT"
    assert call["with"] == {
        "aws-profiles": "${{ steps.aws-config.outputs.profiles }}",
        "aws-regions": "eu-north-1",
        "history-dir": "wardscape-history",
    }


def test_action_requires_one_of_paths_or_aws_regions_at_run_time_only() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    for name in ("paths", "aws-profiles", "aws-regions"):
        assert action["inputs"][name]["required"] is False


def write_config(tmp_path: Path, accounts: str) -> subprocess.CompletedProcess[str]:
    step = next(s for s in workflow()["jobs"]["scan"]["steps"] if s.get("id") == "aws-config")
    return subprocess.run(  # noqa: S603
        ["bash", "-c", step["run"]],  # noqa: S607
        env={
            "PATH": os.environ["PATH"],
            "ACCOUNTS": accounts,
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ENV": str(tmp_path / "env"),
            "GITHUB_OUTPUT": str(tmp_path / "output"),
        },
        capture_output=True,
        text=True,
        check=False,
    )


def test_config_step_writes_one_role_taking_profile_per_account_line(tmp_path: Path) -> None:
    result = write_config(tmp_path, "sandbox=123456789012\nsecond=111122223333\n")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "aws-config").read_text() == (
        "[profile sandbox]\n"
        "role_arn = arn:aws:iam::123456789012:role/wardscape-read\n"
        "credential_source = Environment\n"
        "duration_seconds = 900\n\n"
        "[profile second]\n"
        "role_arn = arn:aws:iam::111122223333:role/wardscape-read\n"
        "credential_source = Environment\n"
        "duration_seconds = 900\n\n"
    )
    assert (tmp_path / "env").read_text() == f"AWS_CONFIG_FILE={tmp_path}/aws-config\n"
    assert (tmp_path / "output").read_text() == (
        "profiles<<END_OF_PROFILES\nsandbox\nsecond\nEND_OF_PROFILES\n"
    )


def test_config_step_refuses_a_malformed_line_without_repeating_it(tmp_path: Path) -> None:
    canary = "CANARY-account-line-91c2"
    result = write_config(tmp_path, f"sandbox=123456789012\n{canary}\n")
    assert result.returncode == 2
    assert canary not in result.stdout + result.stderr
