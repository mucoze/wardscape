# Specification: a manifest supplements a collected snapshot

Status: accepted.

## Problem

The CloudFormation collector reads what a template states, and records the rest as gaps: who may
call an agent, what it reads directly, what its tools read and write, and the permissions of its
roles. The path rules need those facts, so a collected snapshot alone never shows a full path. For
the example template the report has 16 gaps and no path finding.

A manifest can state those facts, but today it must describe the whole application. A team that
deploys with CloudFormation would describe every agent twice, and the two descriptions drift apart.

## Scope

- A manifest that describes only what a collected snapshot lacks, combined with that snapshot into
  one snapshot.
- An option `--manifest PATH` for `wardscape collect cloudformation`. Later collectors offer the
  same option.

## Out of scope

- Combining two collected snapshots, or two manifests.
- Reporting a manifest entry that matches nothing collected as stale. Such an entry is kept as a
  declared resource, because a manifest also describes agents that only exist in code.
- A finding for a disagreement between the sources. That needs a new kind of result and a schema
  change; this specification reports a disagreement as a gap.
- Changes to the manifest format. Its version stays 1.

## Design

1. **Matching.** A manifest entry describes the collected resource with the same id. The manifest
   builds ids as `<prefix>/<key>`, and the collector uses the same prefixes, so the key of the
   entry is the rest of the collected id: `agents: {CreditAssistant: ...}` describes
   `agent/CreditAssistant`, and `tools: {CreditAssistant/contracts: ...}` describes
   `tool/CreditAssistant/contracts`. The gap lines of a report show these ids. Two resources with
   the same id but different kinds are an error.
2. **Resources and relationships** are the union of both sources. For each attribute of a matched
   resource or relationship, a value that only one source states is kept. Equal values are kept. If
   the sources state different values, the attribute becomes unknown and a gap names it, with the
   reason `the collected configuration and the manifest disagree`. A missing fact gives `unknown`,
   and so does a contradiction. The collected name of a resource is kept.
3. **Gaps.** A collector reports a gap for every relationship that it covers but cannot state. The
   merge relies on this contract:
   - A collected gap `<id>.<field>` closes if the manifest has an entry for `<id>` that states
     `<field>`. The manifest states a required field when it has no gap for it. It states the
     optional `identity` of a tool when it names one.
   - A manifest gap for a matched resource closes if the collected snapshot has no gap for that
     field, because the collector stated it.
   - Every other gap is kept, including gaps for fields that a manifest cannot express, such as
     `collaborators` and `guardrail`.
4. **References.** A manifest entry can refer only to entries of the same manifest. To connect a
   manifest resource to a collected one, the manifest adds an entry with the collected key. An
   entry that states nothing, such as `knowledge_sources: {ContractsIndex: {}}`, only makes the
   name available. Its own gaps close under item 3.
5. **Header.** The combined snapshot keeps the collection time of the collected snapshot. Its
   source names both, for example `cloudformation:template.yaml + manifest:credit`. Provenance
   stays as each source gave it; a fact stated by both keeps `observed` if either source observed
   it, otherwise `declared`.
6. **Evidence.** The application digest covers resources and relationships, so evidence recorded
   for the manifest alone does not match the combined snapshot. This is intended: it describes a
   different application.

## Decisions

- Matching uses the id, without a separate field: the format does not change, and a wrong kind fails
  loudly.
- `--manifest` belongs to the collector, so that `scan` and `diff` keep reading one snapshot each.

## Acceptance criteria

- [x] `examples/bedrock-assistant/wardscape.yaml` supplements the example template. Collected with
      it, the snapshot has no gaps, and `untrusted_input_to_business_write` fails for the path from
      a customer email to the credit API.
- [x] Each rule of items 2 and 3 has a test: a value from one source, equal values, different
      values, a closed collected gap, a closed manifest gap, a kept gap, a tool identity, and two
      kinds under one id.
- [x] A manifest that matches nothing gives the union of both snapshots with all their gaps.
- [x] Collecting without `--manifest` gives the same snapshot as today. The golden files do not
      change.
- [x] The README explains the supplement and its matching rule. The threat model needs no change:
      the inputs are the same.
