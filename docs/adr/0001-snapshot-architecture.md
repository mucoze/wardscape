# 0001: Separate collection from analysis with a versioned snapshot

Status: accepted

## Context

Cloud APIs are slow, need credentials and change over time. Analysis should be repeatable and
possible without access to the environment.

## Decision

Collectors produce a versioned `Snapshot`. The engine accepts only a snapshot and has no knowledge
of files, networks or cloud SDKs. The JSON Schema is published in `schemas/`.

## Consequences

- Rules can be developed and tested without a cloud account.
- The same snapshot always produces the same findings.
- Results are only as current and complete as the snapshot, so collectors must record what they
  failed to read in `gaps`.
- Format changes need a new schema version.
