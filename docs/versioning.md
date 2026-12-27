# Versioning

wardscape is below 1.0. This page says what a version change promises for each interface, so that
you can decide how carefully to read a release before you upgrade. The rule for removing anything is
in [Deprecation](#deprecation).

wardscape uses [Semantic Versioning](https://semver.org/) for the package. The package version, the
snapshot `schema_version` and the report `report_version` are three separate numbers. A release can
change one without the others.

Each section says which number its "1.0" and "below 1.0" refer to. In the command line section they
mean the package version. In the snapshot and report sections they mean `schema_version` and
`report_version`, so the format can reach 1.0 in a different release from the package.

## Beta

The beta named in the [roadmap](roadmap.md) closes phase 3. It is a 0.x release, so the rules below
for versions below 1.0 apply to it. As with alpha for 0.2.0, the word beta is a label and not part of
the version number.

From the beta on, the snapshot and report formats change only by addition: no attribute or key is
removed, renamed or changed in meaning. An addition still follows the rules of the
[snapshot](#snapshot) and [report](#report) sections, so a new snapshot attribute raises
`schema_version`, and a new report key does not raise `report_version`. An older tool still exits
with 2 on a newer snapshot. The promise does not make a newer snapshot readable by an older tool.

The promise covers the snapshot and report formats only. The command line keeps the rules of its
table.

## Pre-release spelling

A pre-release that carries a suffix, such as a first release candidate of 1.0, is spelled in the
PEP 440 form that Python packaging uses: `1.0.0rc1`, not `1.0.0-rc.1`. The package version in
`pyproject.toml` and the release tag are both spelled this way, as `v1.0.0rc1`. Python packaging reads
`1.0.0-rc.1` as `1.0.0rc1`, so the built package would carry a different version from its tag. The
release workflow compares the tag with the raw `pyproject.toml` string, so the same spelling must be
used in both places. The beta has no suffix: it is a 0.x version, as described above.

## Command line

The commands, options and exit codes are the interface.

| Part | Below 1.0 | From 1.0 |
|---|---|---|
| Commands, options, option values | May change in a minor release, after a [deprecation](#deprecation) | Change only in a major release, after a deprecation |
| New commands and options | Minor or patch release | Minor or patch release |
| Exit codes `0`, `1` and `2` and their meaning, see the [README](../README.md#use-it-in-ci) | Do not change. A new code counts as a change of the interface | Same |
| Text and HTML output | Not stable. They are for people | Same |
| Error messages on standard error | Not stable. Do not parse them | Same |

SARIF output follows SARIF 2.1.0. Its `partialFingerprints` entry `wardscape/v1` holds the finding
fingerprint and follows the fingerprint rules below. `--sarif-category` adds `automationDetails.id` to the run, a new
option that does not change output given without it.

The history file written by `--history` states its format in `history_version`; see
[History file](#history-file). The accepted-risk file read by `--accept` states its format in `version`, which is `1`. A change to
it follows the rules for the command line. A custom rule file read by `--rules` states its format in
`version`, which is `1`; its schema is [`schemas/rules.schema.json`](../schemas/rules.schema.json),
printed by `wardscape schema rules`. A key the release does not know is rejected, so a new key
raises `version`. An organization policy file read by `--policy` also states `version`, which is `1`;
its schema is [`schemas/policy.schema.json`](../schemas/policy.schema.json), printed by
`wardscape schema policy`, and it follows the same rule.

## Snapshot

A snapshot states its format in `schema_version`, for example `0.8`. The schema is
[`schemas/snapshot.schema.json`](../schemas/snapshot.schema.json), printed by `wardscape schema`.

- Below 1.0, every change to the schema raises `schema_version`, including an added optional
  attribute. A snapshot rejects unknown attributes, so an older tool cannot read a newer snapshot.
- A tool reads only the `schema_version` it was built for and exits with 2 on another. Regenerate the
  snapshot with the matching version of `wardscape collect`, or edit its version after reading the
  release notes.
- From 1.0, removing or renaming an attribute or changing its meaning raises the major number. Adding
  an optional attribute raises the minor number, and a tool reads every snapshot with the same major
  number and a lower or equal minor number.

## Report

`scan -f json` prints the report and `diff -f json` prints the differences. Both state their format
in `report_version`. The schemas are
[`schemas/report.schema.json`](../schemas/report.schema.json) and
[`schemas/diff.schema.json`](../schemas/diff.schema.json), printed by `wardscape schema report` and
`wardscape schema diff`. CI validates the output of the examples against them.

- Below 1.0, a change that removes or renames a key, changes the type, the meaning or the allowed
  values of a key, or changes how fingerprints are computed raises `report_version`. The release
  notes name it.
- Below 1.0, a new key does not raise `report_version`. The schemas allow keys they do not list, so
  validate with them and ignore keys you do not know.
- A finding with an `acceptance` still has the status `fail`. A consumer that ignores the key
  treats it as a failure, which is the safe reading. Adding the key did not raise `report_version`.
- `tool_version`, finding titles, messages and remediation text change with any release. Do not
  match on them.
- Rule ids, statuses (`pass`, `fail`, `unknown`) and severities are part of the format. A new rule
  id is a new value and not a break. The schemas list statuses and severities as closed sets, so a
  new status or severity, and a renamed or removed value of any of the three, raises
  `report_version`.
- From 1.0, a break raises the major number of `report_version`, and a new key raises the minor
  number.

## History file

`scan --history FILE` reads and writes a JSON file that states its format in `history_version`, which
is `1`. Its schema is [`schemas/history.schema.json`](../schemas/history.schema.json), printed by
`wardscape schema history`.

- A release reads every `history_version` up to its own and writes its own. An older release exits
  with 2 on a newer file, and a file that has a key the release does not know is rejected, so a new
  key raises `history_version`.
- The labels the history adds to the report and the diff are new keys only (`history` on a finding
  and on the report), so `report_version` stays `0.5`. A consumer that ignores them still reads a
  failure as a failure.
- Until 1.0, a change to the file follows the rules of the command line.

## OCSF output

`scan --format ocsf` writes OCSF Detection Finding events, one per line. It adds no key to the
report, so `report_version` is unchanged. The events claim the OCSF release named in
`metadata.version` (1.10.0). A new OCSF release is adopted in a minor release and named in the
changelog, never silently. Until 1.0, the mapping of wardscape fields to OCSF attributes follows
the rules of the command line.

## Finding fingerprints

A fingerprint identifies a finding across runs, so that `diff`, attack-test evidence and your own
baselines can refer to it. It is the first 32 hexadecimal characters of the SHA-256 hash of the
UTF-8 text of the JSON list `[rule id, resource id, [path node ids]]`, where the path node ids are
the ids of the steps of the finding path in order. A finding without a path has an empty list.

The text is written the way Python's `json.dumps` writes it by default: one space after each comma
and colon, and non-ASCII characters escaped. Compact JSON gives another value. For example, the text

```json
["agent_without_audit_logging", "agent/credit-assistant", []]
```

hashes to the fingerprint `46985a870711215e6b1f61a097b07332`.

Changing one of these three parts changes the fingerprint. Everything else does not: status,
severity, title, message, remediation, fixes, evidence, and attributes of the resources.

Three things follow:

- Renaming a rule, or a resource id in a manifest, gives the finding a new fingerprint. `diff` then
  reports the old failure as no longer present and the new one as introduced.
- A change to what a collector uses as a resource id, or a rule that finds a different path, does
  the same. The release notes say so when a release does this.
- Changing how the fingerprint is computed is a break of the report format. It raises
  `report_version`.

The fingerprints of the example findings are pinned in `tests/unit/test_fingerprints.py`, which takes
two of them from `examples/fleet-finance/evidence.json`. A change to them shows in review as a
change to one of those files.

## Deprecation

Below 1.0, wardscape removes or changes incompatibly a command, option, option value, exit code,
snapshot attribute or report key only after it has warned about it in at least one earlier minor
release. For example, something deprecated in 0.3 can go in 0.4.

- A deprecated command line part prints a warning on standard error, and the exit code stays the
  same.
- A deprecated key in a snapshot or report is marked `"deprecated": true` in its schema and is still
  written.
- The release notes list every deprecation and every removal.

Exceptions are a change that fixes a security problem, or that removes a collected value that
should never have been collected. The release notes explain these.

From 1.0, the same rule holds, and removal happens only in a major release.
