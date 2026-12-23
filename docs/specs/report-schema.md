# Specification: a schema for the JSON report

Status: accepted.

## Problem

`wardscape scan -f json` and `wardscape diff -f json` are file formats that other tools read, and
users store finding fingerprints in evidence files and in their own baselines. Only the snapshot has
a published schema. A change to the report or to a fingerprint can break a consumer without any
signal in review or CI. The promise about what a version number means is not written down.

## Scope

- `wardscape schema report` and `wardscape schema diff` print the JSON Schema of the two outputs.
  `wardscape schema` without an argument still prints the snapshot schema, as before.
- The schemas are committed as `schemas/report.schema.json` and `schemas/diff.schema.json`. A unit
  test fails when a committed file differs from the regenerated one.
- CI validates `scan -f json` and `diff -f json` of the examples against the committed schemas, as
  it does for SARIF.
- `docs/versioning.md` states what a version change means for the command line, the snapshot, the
  report and fingerprints, and the deprecation rule.
- One test pins the fingerprints of the example findings. It takes the two that the example
  evidence file tests from that file.
- The diff output carries `report_version`, so a consumer can tell which format it holds.

## Out of scope

- Reading older snapshot versions. Today a tool accepts only its own `schema_version`.
- Changing any fingerprint, rule or finding.
- The text and HTML outputs, which are for people and not stable.

## Design

The schemas describe the output, not the input, so they use the serialization mode of the model.
This includes the computed `fingerprint`. Models in the output set
`json_schema_serialization_defaults_required`, because the output always contains every field.
Consumers can rely on a key being present, and the schema fails a document that lacks
`report_version`. The schemas do not forbid extra keys, so a consumer that validates is not broken by
a later additive field.

The diff gets a `report_version` field with the same value as the report. Both take it from one
constant. This adds a key and removes none.

## Acceptance criteria

- `wardscape schema` prints exactly what it printed before.
- The committed schemas equal the regenerated output.
- The CI step validates both outputs of the examples and fails on a document that lacks a required
  key.
- A change to the fingerprint formula, to a rule id or to a resource id of an example fails the pin
  test.
- Links in the new and edited documents resolve.
