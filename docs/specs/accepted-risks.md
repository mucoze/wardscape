# Specification: accept a risk with an owner, a reason and an expiry

Status: accepted. See [ADR 0009](../adr/0009-accepted-risks-and-exit-codes.md) for how acceptance
relates to exit codes.

## Problem

A team cannot always fix a failure before a release. Today the only ways to keep `--fail-on` green
are to lower the threshold or to stop running the check, and both hide the failure. A pipeline needs
a way to say that a person has looked at one failure, owns it and will look again by a date, while
the report keeps showing the failure.

## Scope

- An option `--accept FILE` for `wardscape scan` and `wardscape diff`.
- A file that lists accepted failures by fingerprint, each with an owner, a reason and an expiry
  date.
- An accepted failure keeps its status `fail` and its severity. Every output format lists it and
  counts it as accepted. It does not count towards `--fail-on` until the entry expires.
- An entry that matches no failing finding is reported. An expired entry is reported and its
  finding counts towards `--fail-on` again.
- SARIF `suppressions`, report and diff schema fields, a threat model row.

## Out of scope

- Accepting `unknown` results, gaps or `--fail-on-unknown`. Missing information is not a decision
  that someone can accept for a date.
- Accepting by rule id, resource id or pattern. An entry names one finding, so a new failure of the
  same rule is never accepted by accident.
- A review workflow, signatures or a central register. The file lives in the repository, and its
  review is the review of the pull request that changes it.
- Muting findings that wardscape does not report, and Prowler results.

## Design

**File.** YAML read with the strict loader of the manifest (no aliases, no duplicate keys, at most
1 MB):

```yaml
version: 1
accepted:
  - fingerprint: "46985a870711215e6b1f61a097b07332"
    owner: platform-security
    reason: Credit assistant logging ships with the audit platform in Q3.
    expires: 2026-09-30
```

`version` is `1`. Every entry has the four keys and no others. `fingerprint` is 32 lowercase
hexadecimal characters, written in quotes because YAML reads a fingerprint of only digits as a
number, and appears once. `owner` and `reason` are non-empty text of at most 200 and
1,000 characters. `expires` is a calendar date. A file with more than 1,000 entries is rejected.

**Reading.** A file that cannot be read or does not match gives exit code 2 and an error that names
the location and the reason in the file, never a value from it, as for snapshots. Nothing is printed
on standard output.

**Matching.** Today is the date on the computer that runs the command. An entry whose fingerprint
belongs to a finding with status `fail` is:

| Entry | Result |
|---|---|
| expires today or later | the finding is accepted |
| expired before today | the finding is not accepted; the entry is listed as expired |
| no failing finding has the fingerprint | the entry is listed as unmatched |

An entry is valid through the whole day of its expiry date, so on that date the finding is still
accepted. An entry that expired and also matches nothing is listed as unmatched. Unmatched and
expired entries do not change the exit code by themselves: an expired entry changes it because the
finding counts again.

**Model.** `Finding` gets an optional `acceptance` (fingerprint, owner, reason, expires), set only
after analysis. `Report` and `Diff` get `unmatched_acceptances` and `expired_acceptances` (lists of
the same record), and `Report` gets `acceptances_read`. The fingerprint, status and severity of a
finding never depend on acceptance. The engine does not read the file or the clock; the command
line reads both and calls one function that returns an updated report.

**Exit code.** `--fail-on` ignores findings that are accepted. In `diff`, an introduced finding that
is accepted does not count towards `--fail-on`. `--fail-on-unknown` is not affected.

**Output.**

- Text: an accepted finding is listed in its place with a line `Accepted by <owner> until <date>:
  <reason>`, and the summary adds `Accepted: N`. Unmatched and expired entries get a line each.
- JSON: the fields above.
- SARIF: a result for an accepted finding gets `suppressions` with `kind` `external`, `status`
  `accepted`, a `justification` of reason, owner and date, and the owner and date in `properties`.
  SARIF requires every result of a run to have `suppressions` or none, so when a file was read,
  every other result gets an empty list. GitHub does not document that code scanning reads
  suppressions, so do not rely on it to close alerts. Unmatched and expired entries are tool
  execution notifications at level `warning`.
- HTML: the finding card names owner, date and reason, the header counts accepted failures, and
  unmatched and expired entries have a section. Owner and reason pass through `sanitize` and stay
  escaped.
- Diff: the same file applies to both inputs. Findings carry their acceptance, and the unmatched and
  expired lists describe the second input. The text summary adds `Accepted: N` for accepted
  introduced and unchanged failures.

**Versions.** The change adds keys and no values to the report, so by
[versioning](../versioning.md) `report_version` stays `0.5`, and the schemas are regenerated. The
meaning of `--fail-on` changes only when `--accept` is given, so the exit codes keep their meaning.

## Acceptance criteria

- Tests cover a match, expiry on the boundary date and the day after, an unmatched entry, an entry
  for a finding that passes, and malformed files that put a canary value in every field.
- The SARIF with suppressions and the JSON validate against the SARIF 2.1.0 schema and the committed
  schemas.
- Owner and reason with markup and control characters are escaped in text and HTML.
- Reviewed golden files carry only the new empty fields.
- The threat model lists the acceptance file.
