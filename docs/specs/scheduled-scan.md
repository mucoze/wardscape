# Specification: the weekly AWS scan

Status: accepted. The Action step, the example workflow and the setup script are built, and the
example was tested and works. Phase 3 of the [roadmap](../roadmap.md) is met and closed by
0.4.0.

## Problem

The Action scans files. A team that wants its live AWS accounts checked every week writes the AWS
sign-in, the install of the AWS client and the history steps itself, and the result is not a
report of what changed. Teams change AI agent settings in the AWS console, where no pull request
or CI check sees them. Phase 3 of the roadmap ends when a scheduled CI job scans an organization
and reports what changed since the last run, which needs this job to exist and to run.

## Scope

- Two Action inputs, `aws-profiles` and `aws-regions`, one value per line. With `aws-regions`
  the step runs `wardscape collect bedrock` and scans the snapshot together with the listed paths.
- `paths` becomes optional. At least one of `paths` and `aws-regions` is required.
- A step summary with `history-dir`: per scanned file, the six history counts and the date of the
  run that was compared, or that the history started.
- `examples/scheduled-scan/scheduled-scan.yml`, a workflow that scans
  every Monday, and `examples/scheduled-scan/aws-setup.sh`, which creates the read-only roles.
- A CI guide section, threat model rows, a changelog entry and Dependabot coverage of
  `action/aws-requirements.txt`.

## Out of scope

- A workflow in this repository. The example is the only workflow the project ships.
- Storing an AWS key. The job signs in with a GitHub token that AWS turns into 15-minute
  credentials, so nothing long-lived exists.
- Collectors other than Bedrock and AgentCore, Organizations listing, and changing any status,
  severity or exit code: history stays context ([finding history](finding-history.md)).
- Running a self-hosted runner.

## Design

**Inputs.** The Action environment carries `INPUT_AWS_PROFILES` and `INPUT_AWS_REGIONS`; values are
never run as shell code. With `aws-profiles` empty the standard credential chain is used.
`aws-profiles` without `aws-regions` is an error (exit 2), because `collect` needs a region.

**Install.** `install.sh` always installs `requirements.txt` and `build-requirements.txt`. When
`INPUT_AWS_REGIONS` holds a value it also installs `action/aws-requirements.txt`: boto3 and its
dependencies, compiled from `action/aws-requirements.in` with the versions and hashes of `uv.lock`,
in the same `pip --require-hashes` call. The script unsets `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN` first, so no build step of a dependency sees credentials or can
ask GitHub for the job's token, whatever a previous step exported. The requirements file lists
every dependency that `uv.lock` records for boto3, and a test checks each version and hash against
`uv.lock`. Dependabot updates `uv.lock` and recompiles the file in one pull request, with boto3,
botocore and s3transfer grouped, because each boto3 release requires a botocore at least as new as
itself.

**Collect.** `scan.sh` runs `wardscape collect bedrock --region R ... --profile P ... --output
wardscape-aws.json`, then scans that snapshot like a listed path, with the same options and
history file. A failed collection prints a fixed message, never the profile or region values the
tool received, and the step exits 2 after every other file is scanned. A profile that cannot be
read while another can is a gap in the snapshot, as `collect` already does.

**Summary.** With `history-dir` and `GITHUB_STEP_SUMMARY`, `scan.sh` also writes a JSON report of the
same snapshot and appends one table row per scanned file: new, returning, unchanged, resolved,
no longer present and now unknown, and the date of the compared run or "history started". A second
scan of one snapshot repeats the run and leaves the history file unchanged
([finding history](finding-history.md#design)), so the extra scan records no extra run. The
summary holds counts and a date, never a title, a name or a path other than the file's own.

**Workflow.** `scheduled-scan.yml` runs on `cron: "0 5 * * 1"` and `workflow_dispatch`, with
permissions `contents: read` and `id-token: write`, one non-cancelling concurrency group and a
15-minute timeout. Steps: checkout without persisted credentials; restore `wardscape-history`
with `actions/cache/restore`; write `$RUNNER_TEMP/aws-config` with one profile per `NAME=ID`
line of the secret `WARDSCAPE_AWS_ACCOUNTS` (`role_arn` of `wardscape-read`,
`credential_source = Environment`, `duration_seconds = 900`) and set `AWS_CONFIG_FILE`;
`aws-actions/configure-aws-credentials` pinned to a commit, with the secret `WARDSCAPE_AWS_ROLE`,
`eu-north-1`, 900 seconds and no session tagging; the Action with those profiles,
`aws-regions: eu-north-1` and `history-dir`; `actions/cache/save` under `always()` with the run
id in the key. No artifact is uploaded. GitHub removes a cache entry that nobody used for 7 days,
and a Monday run can start later than the previous run saved its entry, so a second schedule, on
Thursday, starts a job that only restores the history. It holds no AWS sign-in and only
`contents: read`; restoring marks the entry as used. The workflow names no environment, because a private
repository on a free account has none; `aws-setup.sh ci OWNER/REPO NAME` makes AWS trust only that
repository's `main`, by an exact match of the token subject. A repository created after July 15,
2026 has a subject with numeric IDs, `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`, so the script
also takes `OWNER@ID/REPO@ID`; without the IDs such a repository fails to sign in with "Not
authorized to perform sts:AssumeRoleWithWebIdentity".

**Roles.** `wardscape-ci` can only take `wardscape-read` roles. `wardscape-read` holds the
read-only actions of [the AWS guide](../guide/aws.md). Adding an account is one role and one
secret line.

## Acceptance criteria

- [x] Tests: each profile and region reaches `collect`, and the snapshot is scanned with the
  listed paths; a failed collection exits 2 after the other files, with no value echoed; install
  skips the AWS packages without `aws-regions` and unsets the five variables; the summary holds
  the counts of a real two-run history of the service desk example.
- [x] The project gate passes, and no test calls AWS or GitHub.
- [x] Two live runs of the example compare with each other and list each account. Tested and
  works.
