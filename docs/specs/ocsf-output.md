# Specification: OCSF output for SIEMs

Status: accepted. The format is built. Phase 3 of the [roadmap](../roadmap.md). It builds on
[finding history](finding-history.md), whose labels it carries.

## Problem

A security team that runs a scheduled scan wants the findings in its SIEM or data lake, next to its
other alerts. Many of these tools read the Open Cybersecurity Schema Framework (OCSF). Today the
choices are SARIF, which fits code scanning and not event stores, and the JSON report, which is
wardscape's own shape. Each team writes its own converter.

## Scope

- A new value `ocsf` for `wardscape scan --format`.
- The output is newline-delimited JSON: one OCSF event per line, ready for ingestion, and nothing
  when there is nothing to report.
- Which findings become which events, and which wardscape fields map to which OCSF attributes.
- A section in the CI guide and a row in the threat model.

## Out of scope

- Sending events anywhere. wardscape writes to standard output; shipping is the user's pipeline
  ([ADR 0008](../adr/0008-product-scope.md)).
- OCSF on `diff`, `bom` or `collect`, and reading OCSF back. Reading is `--prowler`, which is
  [ADR 0007](../adr/0007-findings-from-other-tools.md)'s business.
- OCSF profiles (`cloud`, `host`, `security_control`, ...). The event claims only the base
  attributes of its class. A profile would add attributes that wardscape cannot state truthfully
  from a snapshot.
- Checking events against the OCSF schema at run time, and bundling the schema (see Licence).
- Changing a finding's status, severity, fingerprint or the exit code. Like history, the output is a
  view ([ADR 0005](../adr/0005-test-evidence.md)).
- Passing results. As in SARIF, only failures and unknown results are reported.

## Licence check (ADR 0004)

ADR 0004 asks for the licence of the specific material before anything is copied or adapted.

- The OCSF schema repository `ocsf/ocsf-schema` ships `LICENSE` with the Apache License 2.0, and its
  README says the same. Read on 2026-12-26 from the `main` branch, which is version 1.11.0-dev; the
  released schema served by `schema.ocsf.io` is 1.10.0. Apache-2.0 is compatible with this project.
- The design copies no schema file, no dictionary text and no sample. The output is written with the
  standard library, as the CycloneDX output is. The only third-party content is attribute names,
  enum values and numbers (`class_uid` 2004, `severity_id`), which are the interface being
  implemented, plus the version string.
- Therefore no entry for copied material is needed. `THIRD_PARTY_NOTICES.md` gets one sentence, as
  for ATLAS: identifiers refer to OCSF 1.10.0, whose schema licence is Apache-2.0, and nothing is
  copied.
- If a later change bundles the schema for validation, ADR 0004 applies again: keep the licence
  text and record the commit in `THIRD_PARTY_NOTICES.md`. This specification does not do that.

## Design

**Class.** Detection Finding (`class_uid` 2004, category Findings 2). It is the generic finding
class and needs no profile. Compliance Finding (2003) was rejected: it needs a compliance object and
control status that most rules do not have.

**Events.** One event per line, in the order of the report's failures, then its unknown results, then
closed failures.

| Source | Event |
|---|---|
| A failing finding | `activity_id` 1 (Create), `type_uid` 200401 |
| An unknown result | the same, with `status_id` 0 |
| With `--history`: a failure in `resolved` or `no_longer_present` | `activity_id` 3 (Close), `type_uid` 200403, `status_id` 4 (Resolved) for `resolved`, 99 (Other) for `no_longer_present` |

`now_unknown` failures give no Close event: they are not closed, and the same fingerprint appears
as an unknown event.

**Mapping.**

| OCSF attribute | Value |
|---|---|
| `class_uid`, `class_name`, `category_uid`, `category_name` | 2004, `Detection Finding`, 2, `Findings` |
| `activity_id`, `activity_name`, `type_uid`, `type_name` | as in the table above |
| `time` | the snapshot's `collected_at` in epoch milliseconds, so the same files give the same events and no clock is read |
| `severity_id`, `severity` | low 2, medium 3, high 4, critical 5. An unknown result keeps its rule's severity |
| `status_id`, `status` | 1 `New` for a failure; 3 `Suppressed` for an accepted one; 0 `Unknown` for an unknown result |
| `message` | the finding's message, through `sanitize` |
| `finding_info.uid` | the fingerprint, so an event, its later Close event and its SARIF result correlate |
| `finding_info.title`, `.desc` | the rule title; the sanitized message. A Close event has no title: it carries the rule id |
| `finding_info.analytic` | `{type_id: 1, type: "Rule", uid: rule_id, name: title}` |
| `finding_info.created_time` | first failed date in epoch milliseconds, only with `--history` |
| `remediation.desc` | the rule's remediation text, sanitized |
| `resources` | one entry: `uid` the resource id, sanitized |
| `metadata` | `version` `1.10.0`, `product` `{name: "wardscape", vendor_name: "wardscape", version}` |
| `unmapped.wardscape` | `rule_id`, `status`, `attack_path` (node ids), and with `--history` the `label` and, for a returning failure, `previous_status`; with an accepted risk `accepted_owner` and `accepted_until` |

Attack test evidence and Prowler results are not exported: they are context from other tools and
would add free text. Names, messages and ids come from collected text, so every string passes
through `sanitize` and `ensure_ascii` keeps the line free of raw control characters.

**Stability.** Keys are written in a fixed order; there is no timestamp of the run, so the same
report gives byte-identical output. Attributes whose value is not known are left out, never written
as a default.

**Versions.** The output adds no key to the report, the diff or the snapshot, so `report_version`
stays `0.5` and the schemas do not change. (Finding history also added keys only and left
`report_version` at `0.5`; no version bump is pending.) The OCSF version the events claim is
`metadata.version`; moving it is a documented change in `docs/versioning.md`, which gets a section
for it: the output follows the OCSF release named there, and a new OCSF release is adopted by a
minor release, never silently.

**Threat model.** A new row: an event is read by a SIEM, so names and messages are an injection
path into dashboards and queries. Mitigated by `sanitize`, JSON escaping and the absence of
prompts, document contents and secrets from the snapshot. Remaining risk: a SIEM that renders a
field as markup or runs it in a query. Attribute values are data, and wardscape cannot know the
consumer.

## Acceptance criteria

- `wardscape scan FILE --format ocsf` prints one JSON object per line for the service-desk example:
  a Create event for each of the 29 failures and each unknown result, with the severities of the report, and nothing for passing results.
- With a history of the second and third runs of the finding-history example, the output also has
  the Close events for the resolved and no-longer-present failures, with the same `finding_info.uid`
  as the earlier Create events.
- Each event has every attribute the base of the Detection Finding class requires (checked against
  a list typed in the test from the OCSF 1.10.0 dictionary, not computed by the code), and its
  enum values are in the dictionary's ranges.
- Status, severity, fingerprint and exit code are the same with and without `--format ocsf`.
- A rule id, resource id and message with markup, quotes and control characters stay one line and
  are escaped.
- The same report gives byte-identical output; a report without failures gives empty output.
- An accepted failure has `status_id` 3 and the owner; an unknown result has `status_id` 0.
- No new dependency. The CI guide, `docs/versioning.md`, the threat model, `THIRD_PARTY_NOTICES.md`,
  the roadmap and the changelog are updated.
