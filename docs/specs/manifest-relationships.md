# Specification: a relationship that a manifest does not describe is a gap

Status: accepted.

## Problem

A manifest cannot say "I do not know". A relationship that is left out means the same as an empty
list, so a reviewer who omits what they cannot confirm gets a clean report.

A description of the LangGraph agentic RAG example showed the effect. When the `inputs` and
`knowledge` fields of its agent were left out, the only finding about untrusted content disappeared.
No rule reported `unknown`, and `--fail-on-unknown` exited with 0.

Attributes behave correctly: a missing attribute is `None` and the rule returns `unknown`. The
README promises the same for everything ("Leave out what you do not know"). For relationships, the
promise does not hold.

## Scope

The manifest collector (`wardscape.yaml`). Each field below can hide a risk, so it must be stated.

| Section | Fields |
|---|---|
| `agents` | `identity`, `inputs`, `knowledge`, `models`, `tools`, `users` |
| `tools` | `reads`, `writes`, `sends_to` |
| `knowledge_sources` | `content` |
| `user_groups`, `identities` | `roles` |

## Out of scope

- `tools.identity`. Leaving it out has a defined meaning: the tool runs as the identity of the agent
  that calls it.
- `applications.agents`. No rule reads it.
- JSON snapshots. A snapshot is a complete inventory by contract, and its collector records what it
  could not read in `gaps`.
- New relationship types, approval policies and sandboxes. They need a new schema version and their
  own specifications.
- Findings with the status `unknown` for missing relationships. `gaps` already make a report
  incomplete in every output format.

## Design

1. When a field in the table is missing from an entry, the collector adds a collection gap. Its
   scope is the node id and the field, for example `agent/report-assistant.inputs`. Its reason is
   `not described in the manifest`.
2. An empty list, an empty mapping and `identity: null` mean "none" and add no gap. The author
   states what is true. The tool does not guess.
3. Nothing else changes. A gap already makes a report incomplete, appears as a `GAP` line in the
   text output and in the HTML and JSON reports, and makes `--fail-on-unknown` exit with 1. The
   application digest covers only nodes and edges, so recorded evidence stays valid.
4. The manifest version stays 1. Parsing is unchanged. Only a field that is left out gains a
   meaning.

## Acceptance criteria

- [x] A manifest that leaves out any field in the table produces one gap that names the node and
      the field. A test walks the whole table.
- [x] An empty list, an empty mapping and `identity: null` produce no gap.
- [x] Leaving out `tools.identity` produces no gap.
- [x] With `--fail-on-unknown`, scanning such a manifest exits with 1.
- [x] The example `examples/fleet-finance/wardscape.yaml` states every field in the table and is
      still equal to `vulnerable.json`, which has no gaps. The golden files do not change.
- [x] The README section "Describe your application" explains the rule and its small example
      states every field.
- [x] The threat model needs no change: the input is the same.
