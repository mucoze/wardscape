# 0005: Attach test evidence without changing findings

Status: accepted

## Context

A path shows that an attack is possible, not that it works. Tests with a model can show that it
works, but their results vary and apply only to the tested model, texts and settings.

## Decision

- Tests run outside the engine and write an evidence file. `scan` only reads it.
- Each result names a finding by fingerprint. The file names the application by a digest of its
  nodes and edges. If the digest differs, all results are ignored and the report says so.
- Evidence never changes status, severity or exit code.
- A failed attack counts only if the model passed the control scenarios. Otherwise it is
  inconclusive.
- If an attack succeeds although the rule passes, the report points out the contradiction.

## Consequences

- Findings stay deterministic, and a lucky test run cannot hide a failure.
- Any change to the description, even a new name, requires new tests.
- The digest does not cover the model version, the system prompt or the application code.
- Evidence files are not signed, so their origin must be trusted.
