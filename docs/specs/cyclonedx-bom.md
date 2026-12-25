# Specification: CycloneDX AI bill of materials

Status: accepted. Step E of phase 2 of the [roadmap](../roadmap.md). It takes the `mcp_server` and
`agent_memory` nodes from [mcp-delegation-memory.md](mcp-delegation-memory.md).

## Problem

Teams ask what AI components an application is made of: which agents, models, tools, MCP servers,
knowledge sources and memories, and how they depend on each other. wardscape already holds this
inventory in the snapshot, but only in its own format. Supply chain tools read CycloneDX.

## Scope

- A new command `wardscape bom <path>` that writes a CycloneDX 1.6 JSON document for a manifest or
  snapshot. `--output` writes a file instead of printing.
- Which nodes become components or services, which relationships become dependencies, and which
  attributes are kept.

## Out of scope

- Findings. The bill of materials lists what exists, not what is wrong. Vulnerability data and rule
  results stay in the report (SARIF, JSON).
- XML output, CycloneDX versions other than 1.6, signing, and reading a CycloneDX document back.
- Nodes that are not software or data assets: `identity`, `user_group`, `external_input`,
  `business_system` and `external_destination`. They appear only through the attributes below.
- Checking the output against the CycloneDX JSON Schema at run time. That would need the schema as
  third-party material ([ADR 0004](../adr/0004-third-party-material.md)) and a new dependency. The
  output is written with the standard library.

## Design

1. **Document.** `bomFormat` `CycloneDX`, `specVersion` `1.6`, `version` `1`. `serialNumber` is a
   `urn:uuid:` version 5 UUID of the snapshot source and collection time, so the same snapshot gives
   the same document. `metadata.timestamp` is the collection time of the snapshot, not the time of
   the export. `metadata.tools.components` names wardscape and its version.
2. **Mapping of nodes.** `bom-ref` is the node id.

   | Node kind | CycloneDX element |
   |---|---|
   | `ai_application` | component, type `application` |
   | `agent` | component, type `application` |
   | `model_deployment` | component, type `machine-learning-model` |
   | `tool` | component, type `application` |
   | `knowledge_source`, `data_store`, `agent_memory` | component, type `data` |
   | `mcp_server` | entry of `services` |

   Every element carries the property `wardscape:kind` with the node kind. Names are escaped with
   `sanitize`.
3. **Attributes.** Each attribute that is not `None` becomes a property named `wardscape:<attribute>`
   with the value as text (`true`, `false`, or the enum value). An attribute that is not known is left
   out, never written as `false`, so a reader cannot take a gap for a safe setting. A service also
   gets the standard field `authenticated` from `caller_authentication`.
4. **Dependencies.** A relationship between two included nodes becomes `dependsOn` of its source on
   its target. `provides` is reversed: the tool depends on its MCP server. Relationships that touch
   an excluded node are left out. Edge attributes (`approval`, `acts_with_caller_identity`) have no
   place in `dependencies` and are not exported.
5. **Gaps.** If the snapshot has collection gaps, the document has a composition with aggregate
   `incomplete` over all references, and the property `wardscape:collection-gaps` on the metadata
   holds their number. Without gaps no completeness is claimed.
6. **Never collected.** The document holds names, ids and the attributes above. No prompts, document
   contents, URLs, command lines or secrets, because the snapshot has none.

## Acceptance criteria

- [x] The command prints a CycloneDX 1.6 document for a manifest and for a snapshot, and exits with 2
  if the file cannot be read.
- [x] MCP servers are services, memories are data components, and `provides` is reversed.
- [x] Unknown attributes are absent from the output.
- [x] The same snapshot gives byte-identical output.
- [x] No new dependency.
