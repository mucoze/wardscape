# 0003: Collect metadata only and keep uncertainty visible

Status: accepted

## Context

A security tool with broad access is itself a target. Missing permissions can also make an
environment look safer than it is.

## Decision

- Collectors use read-only access and never collect prompts, document contents or secret values.
- Every node and edge records whether it was observed, declared or inferred.
- Unknown attributes stay unset. Rules return `unknown` for them, never `pass`.
- Deterministic code decides findings. A language model does not.

## Consequences

- A leaked snapshot exposes architecture, but not business content or credentials.
- Users see `unknown` results until they provide more access or declare the missing facts.
