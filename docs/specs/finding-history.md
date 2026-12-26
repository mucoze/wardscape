# Specification: finding history across runs

Status: accepted. The command, the file and the outputs are built; see the
[roadmap](../roadmap.md) phase 3.

## Problem

`wardscape diff` compares two files that the user names, so it answers "what does this change add?"
in a pull request. A scheduled scan of an account or a project needs a different answer: what
changed since the last run, and whether a failure is new or came back after a fix. Today the only
way to get it is to keep the previous snapshot and run `diff` by hand, and even then a failure that
was fixed once and fails again looks like any other introduced failure. Phase 3 of the roadmap ends
when a scheduled CI job reports what changed since the last run, and
[ADR 0008](../adr/0008-product-scope.md) keeps that history in files, not on a server.

## Scope

- An option `--history FILE` for `wardscape scan`. The command reads the file, labels the findings
  against the runs it records, and writes the file back with the current run added.
- A history file format: JSON written by wardscape, with a schema printed by
  `wardscape schema history` and committed as `schemas/history.schema.json`.
- Labels for every current failure: `new`, `returning` or `unchanged`. A list of the failures of the
  previous run that no longer fail, split as `diff` splits them: `resolved`, `no_longer_present` and
  `now_unknown`.
- The labels in text, JSON, SARIF and HTML output, report schema fields, an input `history-dir` for
  the GitHub Action, a CI guide section, a section in `docs/versioning.md` and a threat model row.

## Out of scope

- Changing the status, severity or fingerprint of a finding, or the exit code. History is context,
  like attack test evidence and Prowler results ([ADR 0005](../adr/0005-test-evidence.md),
  [ADR 0007](../adr/0007-findings-from-other-tools.md)). Teams that want a scheduled
  job to fail only on new problems use `--fail-on` with accepted risks
  ([ADR 0009](../adr/0009-accepted-risks-and-exit-codes.md)): every known
  failure then has an owner and an end date, and anything else fails the job.
- Labels for `unknown` results and passes. As in `diff`, only failures are labelled.
- Following a finding across a fingerprint change. A renamed rule or resource id shows as
  `no_longer_present` plus `new`, as in `diff` ([versioning](../versioning.md#finding-fingerprints)).
- Storing history anywhere but a local file: no server, database or upload (ADR 0008). Where CI
  keeps the file between runs is the workflow's choice.
- Reading saved reports as history, merging two history files, and locking against two runs that
  write the same file at once.
- A command that prints the runs or a trend chart, and `diff --history`.

## Design

**Labels.** A fingerprint's status in a run is `fail`, `pass`, `unknown` or absent (no finding has
it). Compared with the previous run in the file:

| Previous run | This run | Label |
|---|---|---|
| `fail` | `fail` | `unchanged` |
| not `fail`, and no earlier run in the file has it failing | `fail` | `new` |
| not `fail`, and an earlier run in the file has it failing | `fail` | `returning` |
| `fail` | `pass` | `resolved` |
| `fail` | absent | `no_longer_present` |
| `fail` | `unknown` | `now_unknown` |

`new` and `returning` together are what `diff` calls introduced, and the other labels match the
lists of `diff` with the same names. A failure counts as resolved only if its rule now passes. A
failing finding also carries the date of the first run that recorded it failing, and a returning one
carries its status in the previous run, so a reader can tell "passed, then failed again" from "was
unknown, then failed again". With no earlier run, every failure is `new` and the output says that
this is the first run of the history.

**Runs and dates.** A run's date is the snapshot's `collected_at`: the collection time for a
collector, and the review date for a manifest. Runs are kept in the order they were recorded. The
history reads no clock, so the same files give the same labels.

**The same snapshot twice.** A run is identified by the SHA-256 of the snapshot's JSON and the
wardscape version. When both equal the latest run's and so do the failing fingerprints and the
counts of failed, unknown and gap results, the scan repeats that run's labels and leaves the file
as it is; `--rules` or `--policy` on the same snapshot can change the results, and then it is a new run. So a job that scans one snapshot twice, for SARIF and for HTML, records one run
and shows the same labels in both.

**File.** JSON, written with two-space indentation, runs in recorded order and findings sorted by
fingerprint, so that two versions of the file compare line by line:

```json
{
  "history_version": 1,
  "runs": [
    {
      "collected_at": "2026-01-08T00:00:00+00:00",
      "source": "service-desk",
      "snapshot_digest": "<64 hexadecimal characters>",
      "tool_version": "0.3.0",
      "failed": 27,
      "unknown": 1,
      "gaps": 0
    }
  ],
  "findings": [
    {
      "fingerprint": "9ee135ab3462c9215ce95f8b53db86b0",
      "rule_id": "agent_without_audit_logging",
      "resource_id": "agent/helpdesk-agent",
      "severity": "medium",
      "first_failed": "2026-01-01T00:00:00+00:00",
      "last_failed": "2026-01-01T00:00:00+00:00",
      "status": "pass",
      "previous_status": "fail",
      "label": "resolved"
    }
  ]
}
```

`findings` holds every fingerprint that failed in a kept run, with its status and label in the
latest run (`label` is null when nothing changed and it does not fail). The file keeps at most 1,000
runs; when a run is added beyond that, the oldest is dropped, and a finding that does not fail now
and last failed before the oldest kept run is removed. If it fails again later it is `new`. It holds
no titles, messages, paths, names or attributes, only ids, severities, dates and counts.

**Reading.** A missing file starts a new history, and the output says so. Otherwise the file is read
like the other inputs: at most 50 MB, duplicate keys rejected (`safe_json`), unknown keys rejected,
at most 1,000 runs and 100,000 findings, fingerprints of 32 lowercase hexadecimal characters and
each fingerprint once. A release reads every `history_version` up to its own and writes its own; an
older release exits with 2 on a newer file. A file that cannot be read or does not match gives exit
code 2 and an error that names the location and the reason, never a value from the file. Nothing is
printed on standard output and nothing is written.

**Writing.** The command line writes the new file to a temporary file beside it and renames it over
the old one, so an interrupted run leaves the old file. It writes before it prints the report; if
the write fails, the exit code is 2 and nothing is printed. `--fail-on` and `--fail-on-unknown` keep
their meaning, and a run that exits with 1 is still recorded.

**Model.** A new module `src/wardscape/history.py` holds the file model and one function,
`apply_history(report, history, snapshot_digest)`, which returns the labelled report and the new
history. It reads no file and no clock; the command line reads and writes the file. `Finding` gets
an optional `history` (label, first failed, previous status). `Report` gets an optional `history`:
the number of earlier runs, the date, source and version of the previous run, whether the history
started with this run, whether the run repeated the latest one, and the lists `resolved`,
`no_longer_present` and `now_unknown`, each entry with fingerprint, rule id, resource id, severity
and first and last failed dates. Both are null without `--history`.

**Output.**

- Text: each failure gets a line `History: new`, `History: failing since <date>` or `History:
  returning, first failed <date>, passed in the run of <date>` (or `unknown in`, `not present in`).
  A section `Since the run of <date>` lists resolved, no longer present and now unknown failures by
  severity, rule id, resource id and fingerprint. A second summary line gives the `New`,
  `Returning`, `Unchanged`, `Resolved`, `No longer present` and `Now unknown` counts. A note appears
  when the source differs from the previous run's, because the labels then compare different
  scopes.
- JSON: the fields above.
- SARIF: a failure gets `baselineState` `new` (for new and returning) or `unchanged`, and the label
  and first failed date in its `properties`. Unknown results get no `baselineState`. GitHub's SARIF
  documentation does not list `baselineState` (checked on 2026-12-26), so code scanning keeps its
  own alert tracking.
- HTML: the finding card shows the label, the header counts new and returning failures, and the
  three lists have a section. Rule and resource ids pass through `sanitize` and stay escaped.

**Action.** An input `history-dir` names a folder that holds one history file per scanned file,
named as the reports are (`<path with / as __>.history.json`). The Action passes `--history` for
each file and keeps nothing between runs; the CI guide shows a scheduled workflow that restores and
saves the folder with `actions/cache`, and says that a lost cache starts a new history, in which
every failure is new once.

**Threat model.** A new row: a history file is forged, stale or from another scope, or its ids
attack a reader. Only a file named with `--history` is read; labels never change a status, a
severity, a fingerprint or the exit code; the file is read strictly and within limits; ids are
sanitized and escaped; a change of source is noted. Remaining risk: anyone who can edit or replace
the file, for example through a shared CI cache, can make a new failure look unchanged or hide that
one returned. The file is not signed.

**Versions.** The report and the diff gain keys only, so by [versioning](../versioning.md)
`report_version` stays `0.5`, and the schemas are regenerated. The history file gets its own section
in `docs/versioning.md`.

## Acceptance criteria

- Tests run five scans of the service-desk example through one history file: the vulnerable file;
  the same with audit logging on for the helpdesk agent and the prompt attack filter on; the second
  with audit logging off again, the device lookup tool removed and request logging left out; the
  third again, unchanged; and the hardened file. The labels are, in order: 29 new; 27 unchanged and
  2 resolved; 22 unchanged, 1 returning, 4 no longer present and 1 now unknown; the same as the
  third with the file unchanged byte for byte; 23 resolved. The fifth run shows the source note,
  because the hardened file has another name.
- For each pair of consecutive runs that is not a repeat, new plus returning equals what `wardscape diff` lists as
  introduced, and the other lists equal those of `diff`.
- Status, severity, fingerprint and exit code are the same with and without `--history`, for
  `--fail-on` and `--fail-on-unknown`.
- A missing file starts a history. Malformed files, duplicate keys, unknown keys, a newer
  `history_version` and files over each limit exit with 2, write nothing, print nothing on standard
  output and repeat no value; a canary value sits in every field.
- An interrupted write leaves the old file. A run beyond 1,000 drops the oldest run and the findings
  that no kept run has failing.
- Rule and resource ids with markup and control characters are escaped in text and HTML.
- The SARIF output validates against the SARIF 2.1.0 schema, the JSON outputs against the committed
  report and diff schemas, and the history file against `schemas/history.schema.json`.
- Reviewed golden files change only by the new null `history` keys.
- The Action test shows `--history` with one file per scanned path.
- The CI guide, `docs/versioning.md`, the threat model, the roadmap's phase 3 status and the
  changelog are updated.
