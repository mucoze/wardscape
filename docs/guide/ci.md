# Use it in CI: Action, diff and accepted risks

## GitHub Action

The repository's `action.yml` is a composite action. It installs wardscape from the checkout of the
tag or commit that your `uses:` line names, with the dependencies and build backend listed with
hashes in `action/requirements.txt` and `action/build-requirements.txt`, then runs `wardscape scan`
on each file you list. The package index is its only network access, besides the AWS read calls that
`aws-regions` adds, and wardscape itself is never taken from it. It needs a Linux or macOS runner with Python 3.12 or newer (`ubuntu-latest` has it;
otherwise run `actions/setup-python` first).

```yaml
name: wardscape
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      # actions: read # only in private repositories
    steps:
      - uses: actions/checkout@v7
      - uses: mucoze/wardscape@f17818598e1ed9198c6960ce8eda2d6e6aa0c261 # v0.4.0
        with:
          paths: wardscape.yaml
          format: sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: wardscape-results
```

`paths` (or `aws-regions`) is required: a `uses:` line without it stops with exit code 2. Write
`wardscape.yaml` first, as [manifest.md](manifest.md) describes, and commit
it so `actions/checkout` brings it onto the runner. Without the checkout step the scan also stops
with exit code 2, because it cannot read `wardscape.yaml`. The job needs `security-events: write`
for the upload, and `actions: read` as well in private repositories, where code scanning also
needs GitHub Code Security.

In a public repository, results uploaded to code scanning describe weaknesses in your architecture
and may be readable by anyone; scan sensitive applications in a private repository.

Inputs: `paths` (one file per line; optional when `aws-regions` is set), `aws-profiles` and `aws-regions` (see
[Scan AWS accounts every week](#scan-aws-accounts-every-week)), `format`, `output-dir` (default `wardscape-results`), `fail-on`, `fail-on-unknown`, `evidence`, `prowler`
and `accept`, which work as the options of `wardscape scan`, and `history-dir`, described in
[Report what changed since the last run](#report-what-changed-since-the-last-run). `fail-on-unknown` takes `true` or
`false`. Reports other than `text` are written
to `output-dir`, one file per scanned file. With `format: sarif` and two or more files, each run gets
the category `wardscape/<file name>` (the file name is the report's, with `/` written as `__`) as its
`automationDetails.id`, so that `upload-sarif` accepts the whole folder; GitHub refuses a folder
whose SARIF files share an id. A single file gets no category, so alerts already uploaded keep
matching. Adding a second file gives both a category once, which GitHub shows as new alerts. Outside
the Action, `wardscape scan --format sarif --sarif-category <category>` writes the same field. Every file is scanned before the step fails. Pin the
`uses:` line to a commit to pin the action itself.

The Action collects only AWS accounts itself. For agent code, a CloudFormation template, Vertex AI or Azure, run
`wardscape collect ... -o snapshot.json` in an earlier step and list the snapshot in `paths`. Install the release that
the `uses:` line names in that step: a snapshot from a release with another snapshot format stops the scan with exit
code 2. Vertex AI and Azure also need the `gcp` or `azure` extra and a sign-in to that cloud; see
[Vertex AI](vertex.md) and [Azure](azure.md).

To list what an application is made of instead, `wardscape bom wardscape.yaml` writes a CycloneDX 1.6
AI bill of materials. It holds names and settings, no findings.

Reports describe weaknesses in your architecture, so control who can read them.

## Compare with the main branch

To block only new problems, compare the main branch with the proposed change:

```console
$ uv run wardscape diff main.yaml wardscape.yaml --fail-on high
```

A failure counts as resolved only if its rule now passes. Removed resources and missing information
are listed separately.

## Accept a risk

If you cannot fix a failure yet, list it in a file that you review with your code. Each entry names
one finding by its fingerprint, with an owner, a reason and an expiry date:

```yaml
version: 1
accepted:
  - fingerprint: "46985a870711215e6b1f61a097b07332"
    owner: platform-security
    reason: Audit logging ships with the audit platform.
    expires: 2026-09-30
```

```console
$ uv run wardscape scan wardscape.yaml --fail-on high --accept accepted-risks.yaml
```

An accepted failure keeps its status `fail` and its severity. Every format still lists it and counts
it as accepted, and SARIF marks it with a suppression. It does not count towards `--fail-on`, in
`scan` or `diff`, until the end of its expiry date. After that the failure counts again and the
entry is reported as expired. An entry that matches no failing finding is reported as unmatched. It
does not change the exit code. Unknown results cannot be accepted. A file that is malformed gives
exit code 2. Quote the fingerprint, because YAML reads a fingerprint of only digits as a number.
See [the specification](../specs/accepted-risks.md) and
[ADR 0009](../adr/0009-accepted-risks-and-exit-codes.md).

## Report what changed since the last run

A scheduled scan of an account or a project needs to say what changed since the last run, and
whether a failure is new or came back after a fix. `--history FILE` does that with one small file
that wardscape reads and writes:

```console
$ uv run wardscape scan wardscape.yaml --history wardscape.history.json
```

Each failure is labelled `new`, `returning` (it failed, stopped, and fails again) or `unchanged`
against the previous run in the file. The failures of the previous run that no longer fail are
listed as `resolved` (the rule now passes), `no_longer_present` (the resource or path is gone) or
`now_unknown` (information is missing), the same lists as `wardscape diff`. The text, JSON, SARIF
and HTML output show the labels, and SARIF sets `baselineState` to `new` or `unchanged`. A missing
file starts a history, and then every failure is new once.

History is context. It never changes a status, a severity, a fingerprint or the exit code, so
`--fail-on` and `--fail-on-unknown` work as before, and a run that exits with 1 is still recorded.
To fail a scheduled job only on problems nobody knows, accept every known failure with an owner and
an expiry date (see [Accept a risk](#accept-a-risk)) and use `--fail-on`.

A run is dated by the snapshot's `collected_at`: the collection time for a collector, and the review
date (`last_reviewed`) for a manifest. Scanning the same snapshot again with the same version of
wardscape and the same results repeats the labels and leaves the file unchanged, so a job that writes SARIF and HTML from
one snapshot records one run. When the scanned source has another name than in the previous run,
the output says so, because the labels then compare different scopes. A renamed rule or resource
id shows as `no_longer_present` plus `new`.

The file keeps at most 1,000 runs and holds only ids, severities, dates and counts. No title,
message, path or name is stored. `wardscape schema history` prints its schema. A file that is
malformed, too large or from a newer release gives exit code 2, and nothing is written. The file is
not signed: anyone who can replace it, for example through a shared cache, can make a new failure
look unchanged.

In the Action, `history-dir` names a folder that holds one history file per scanned file, named as
the reports are (`<path with / as __>.history.json`). The Action keeps nothing between runs. Restore
and save the folder with `actions/cache`; a lost cache starts a new history, in which every failure
is new once:

```yaml
name: wardscape
on:
  schedule:
    - cron: "0 5 * * 1"
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      # actions: read # only in private repositories
    steps:
      - uses: actions/checkout@v7
      - uses: actions/cache@v4
        with:
          path: wardscape-history
          key: wardscape-history-${{ github.run_id }}
          restore-keys: wardscape-history-
      - uses: mucoze/wardscape@f17818598e1ed9198c6960ce8eda2d6e6aa0c261 # v0.4.0
        with:
          paths: wardscape.yaml
          history-dir: wardscape-history
          format: sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: wardscape-results
```

A cache key that includes the run id saves the folder after every run, and `restore-keys` finds the
latest one. GitHub removes a cache entry that nobody used for 7 days, so a job that runs less often
than weekly, or a weekly run that starts late, loses the history; add a second schedule that only
restores the cache, as the [weekly AWS workflow](#scan-aws-accounts-every-week) does. See
[the specification](../specs/finding-history.md).

## Scan AWS accounts every week

With `aws-regions` the Action reads AWS accounts before it scans. It installs boto3 (hash-pinned in
`action/aws-requirements.txt`, and only for this input), runs `wardscape collect bedrock` with every
profile in `aws-profiles` and every region in `aws-regions`, one value per line, writes the snapshot
to `wardscape-aws.json` and scans it together with `paths`. A collection that fails exits with 2
after the other files are scanned. The Action never holds an AWS key of its own: the workflow gives
it credentials, and the install step removes `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN` first, and the two variables with which a process asks GitHub for the job's token.

With `history-dir`, the step summary of the run lists, for each scanned file, how many failures are
new, returning, unchanged, resolved, no longer present and now unknown, and the date of the run it
compared with, or that the history started.

[`examples/scheduled-scan/scheduled-scan.yml`](../../examples/scheduled-scan/scheduled-scan.yml) is a
workflow that does this every Monday. It holds no AWS key. GitHub gives each
run a token, and AWS turns it into 15-minute credentials for the role `wardscape-ci`, which can do
nothing but take the read-only role `wardscape-read` in each account:

1. In each account, in AWS CloudShell, run
   [`examples/scheduled-scan/aws-setup.sh`](../../examples/scheduled-scan/aws-setup.sh). Run
   `bash aws-setup.sh ci OWNER/REPO NAME` in the first account (AWS then trusts only that
   repository's `main`). GitHub gives a repository created after July 15, 2026 a token subject
   with numeric IDs, so for one write `OWNER@OWNER_ID/REPO@REPO_ID`, with the `owner.id` and `id`
   that `gh api repos/OWNER/REPO` prints; running the script again replaces the subject of an
   existing `wardscape-ci`. Then run `bash aws-setup.sh read CI_ACCOUNT_ID NAME` in each further
   account.
   `remove` deletes what the script created.
2. Store the printed role as the repository secret `WARDSCAPE_AWS_ROLE`, and one `NAME=ID` line per
   account as `WARDSCAPE_AWS_ACCOUNTS`.
3. Copy the workflow to `.github/workflows/` and replace `WARDSCAPE_COMMIT` with the commit of
   wardscape to run. Its other actions are already pinned to commits.

Keep the repository private: the reports describe your accounts. The cache that holds the history
is readable by any job of the repository, so run the workflow only where you trust every job. See
[the specification](../specs/scheduled-scan.md).

## Send findings to a SIEM

`wardscape scan wardscape.yaml --format ocsf` prints [OCSF](https://ocsf.io/) 1.10.0 Detection
Finding events, one JSON object per line, so a log shipper can read standard output or a file. Each
failure and each unknown result is a Create event, with `finding_info.uid` set to the finding's
fingerprint, the rule's severity, and `unmapped.wardscape` holding the rule id, the attack path
as node ids and, with `--history`, the label. An accepted risk has status Suppressed and names its
owner. With `--history`, a failure that was fixed or whose resource is gone gets a Close event with
the same uid, so the SIEM can pair the two; a failure that is now unknown gets no Close event, only
its new Create event. A scan with neither failures nor unknown results prints nothing. The output is a view: it never changes
a status, a severity, a fingerprint or the exit code. wardscape sends nothing; shipping is up to
your pipeline. The Action does not take `ocsf` as a format yet.
