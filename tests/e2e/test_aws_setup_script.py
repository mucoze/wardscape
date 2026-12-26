"""examples/scheduled-scan/aws-setup.sh against a stand-in `aws` command (no AWS call).

Intent: docs/specs/scheduled-scan.md. IAM can need seconds before it accepts a role it just
created as a principal, and CreateRole answers `Invalid principal in policy` until then. The script
must hide that wait, stop with an error when the failure persists and never print Done after it,
and finish a half-made setup when run again.
"""

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "examples" / "scheduled-scan" / "aws-setup.sh"
INVALID = (
    "aws: [ERROR]: An error occurred (MalformedPolicyDocument) when calling the CreateRole "
    'operation: Invalid principal in policy: "AWS":"arn:aws:iam::111122223333:role/wardscape-ci"'
)

# State lives in $STATE: roles/NAME holds the tag, policies/NAME.POLICY exists once written.
STAND_IN = """#!/usr/bin/env bash
mkdir -p "$STATE/roles" "$STATE/policies"
echo "$@" >> "$STATE/calls"
role() { for a in "$@"; do [ "$prev" = --role-name ] && { echo "$a"; return; }; prev=$a; done; }
policy() { for a in "$@"; do [ "$prev" = --policy-name ] && { echo "$a"; return; }; prev=$a; done; }
name=$(role "$@"); pname=$(policy "$@")
case "$1 $2" in
  "sts get-caller-identity") echo 111122223333 ;;
  "iam get-open-id-connect-provider") [ -e "$STATE/oidc" ] ;;
  "iam create-open-id-connect-provider") touch "$STATE/oidc" ;;
  "iam get-role") [ -e "$STATE/roles/$name" ] ;;
  "iam list-role-tags") cat "$STATE/roles/$name" ;;
  "iam update-assume-role-policy") echo updated >> "$STATE/roles/$name.trust"
    for a in "$@"; do case $a in file://*) cp "${a#file://}" "$STATE/trust.$name" ;; esac; done ;;
  "iam put-role-policy") touch "$STATE/policies/$name.$pname" ;;
  "iam get-role-policy") [ -e "$STATE/policies/$name.$pname" ] ;;
  "iam create-role")
    if [ "$name" = wardscape-read ] && [ -n "${REJECTIONS:-}" ]; then
      n=$(cat "$STATE/rejected" 2>/dev/null || echo 0)
      if [ "$n" -lt "$REJECTIONS" ]; then
        echo $((n + 1)) > "$STATE/rejected"
        echo "$INVALID" >&2
        exit 254
      fi
    fi
    for a in "$@"; do case $a in file://*) cp "${a#file://}" "$STATE/trust.$name" ;; esac; done
    echo "${OWNER:-wardscape-aws-setup}" > "$STATE/roles/$name" ;;
esac
"""


def run(tmp_path: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "aws").write_text(STAND_IN)
    (fake / "aws").chmod(0o755)
    return subprocess.run(  # noqa: S603
        ["bash", str(SCRIPT), *args],  # noqa: S607
        env={
            "PATH": f"{fake}:{os.environ['PATH']}",
            "STATE": str(tmp_path / "state"),
            "INVALID": INVALID,
            "WARDSCAPE_RETRY_SECONDS": "0",
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )


def policies(tmp_path: Path) -> list[str]:
    return sorted(p.name for p in (tmp_path / "state" / "policies").iterdir())


def test_a_role_that_iam_does_not_accept_yet_is_retried_quietly_and_both_roles_get_policies(
    tmp_path: Path,
) -> None:
    result = run(tmp_path, "ci", "example-org/agent-scan", "sandbox", REJECTIONS="2")
    assert result.returncode == 0, result.stderr
    assert "Invalid principal" not in result.stderr
    assert result.stdout.count("Done.") == 1
    assert policies(tmp_path) == [
        "wardscape-ci.assume-wardscape-read",
        "wardscape-read.wardscape-collector",
    ]


def test_a_failure_that_lasts_stops_with_the_error_and_never_prints_done(tmp_path: Path) -> None:
    result = run(tmp_path, "ci", "example-org/agent-scan", "sandbox", REJECTIONS="99")
    assert result.returncode == 2
    assert "Done." not in result.stdout
    assert "Invalid principal" in result.stderr
    assert "could not create wardscape-read" in result.stderr


def test_running_again_over_a_half_made_setup_finishes_it(tmp_path: Path) -> None:
    first = run(tmp_path, "ci", "example-org/agent-scan", "sandbox", REJECTIONS="99")
    assert first.returncode == 2
    assert (tmp_path / "state" / "roles" / "wardscape-ci").exists()
    assert not (tmp_path / "state" / "roles" / "wardscape-read").exists()
    second = run(tmp_path, "ci", "example-org/agent-scan", "sandbox")
    assert second.returncode == 0, second.stderr
    assert "Done." in second.stdout
    assert (tmp_path / "state" / "roles" / "wardscape-read").exists()
    assert policies(tmp_path) == [
        "wardscape-ci.assume-wardscape-read",
        "wardscape-read.wardscape-collector",
    ]


def test_a_role_that_someone_else_made_is_never_changed(tmp_path: Path) -> None:
    result = run(tmp_path, "ci", "example-org/agent-scan", "sandbox", OWNER="someone-else")
    assert result.returncode == 0
    calls = tmp_path / "state" / "calls"
    before = calls.read_text().splitlines()
    again = run(tmp_path, "ci", "example-org/agent-scan", "sandbox")
    changes = [
        line
        for line in calls.read_text().splitlines()[len(before) :]
        if line.startswith(("iam update-", "iam put-", "iam create-"))
    ]
    assert changes == []
    assert not (tmp_path / "state" / "roles" / "wardscape-ci.trust").exists()
    assert again.returncode == 2
    assert "was not created by this script" in again.stderr
    assert "Done." not in again.stdout


def ci_conditions(tmp_path: Path) -> dict[str, str]:
    trust = json.loads((tmp_path / "state" / "trust.wardscape-ci").read_text())
    return trust["Statement"][0]["Condition"]["StringEquals"]


def test_a_repository_with_numeric_ids_is_trusted_by_exactly_its_new_token_subject(
    tmp_path: Path,
) -> None:
    # docs.github.com/en/actions/reference/security/oidc: repositories created after
    # July 15, 2026 get repo:OWNER@ID/REPO@ID:ref:refs/heads/main; the plain subject never matches.
    result = run(tmp_path, "ci", "example-org@4821/agent-scan@90317", "sandbox")
    assert result.returncode == 0, result.stderr
    assert ci_conditions(tmp_path) == {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": (
            "repo:example-org@4821/agent-scan@90317:ref:refs/heads/main"
        ),
    }
    assert "repo:example-org@4821/agent-scan@90317:ref:refs/heads/main" in result.stdout


def test_an_environment_keeps_the_numeric_ids_and_a_plain_name_keeps_the_old_subject(
    tmp_path: Path,
) -> None:
    run(tmp_path, "ci", "example-org@4821/agent-scan@90317", "sandbox", "prod")
    assert ci_conditions(tmp_path)["token.actions.githubusercontent.com:sub"] == (
        "repo:example-org@4821/agent-scan@90317:environment:prod"
    )
    (tmp_path / "old").mkdir()
    run(tmp_path / "old", "ci", "example-org/agent-scan", "sandbox")
    assert ci_conditions(tmp_path / "old")["token.actions.githubusercontent.com:sub"] == (
        "repo:example-org/agent-scan:ref:refs/heads/main"
    )


def test_running_the_fixed_script_again_replaces_the_old_subject_of_an_existing_role(
    tmp_path: Path,
) -> None:
    run(tmp_path, "ci", "example-org/agent-scan", "sandbox")
    again = run(tmp_path, "ci", "example-org@4821/agent-scan@90317", "sandbox")
    assert again.returncode == 0, again.stderr
    assert ci_conditions(tmp_path)["token.actions.githubusercontent.com:sub"] == (
        "repo:example-org@4821/agent-scan@90317:ref:refs/heads/main"
    )


def test_a_malformed_id_is_refused_before_anything_is_created(tmp_path: Path) -> None:
    result = run(tmp_path, "ci", "example-org@abc/agent-scan@1", "sandbox")
    assert result.returncode == 2
    assert not (tmp_path / "state" / "calls").exists()
