# Specification: model MCP servers, delegation and agent memory

Status: accepted. Step A of phase 2 of the [roadmap](../roadmap.md); the decisions are recorded in
[ADR 0013](../adr/0013-mcp-delegation-memory-model.md).

## Problem

Phase 2 collects MCP configurations and agent framework code, and later adds rules for delegation,
memory and outside MCP servers. The snapshot cannot state three facts those rules need:

- An MCP server is only a `third_party` tool today (see the remote MCP tools of
  [harness-gateway-links.md](harness-gateway-links.md)). Which server provides a tool, how it is
  reached and whether it is pinned is lost, and one server that provides ten tools looks like ten
  unrelated tools.
- An agent can hand work to another agent. The snapshot has no relationship for it, so the agents of
  a multi-agent application look unconnected and a path through a second agent is not found.
- An agent can keep content between runs. A poisoned entry that one user's session writes and
  another user's session reads is a path the snapshot cannot draw.

## Scope

- The node kinds, attributes and relationships that state the three facts, and the rules for their
  validation.
- What a collector may fill in, and what stays `None` (unknown).
- The order of steps B to G that build on it.

## Out of scope

- Code: this change adds no model, collector, rule or schema change. The snapshot stays at
  `schema_version` `0.7` until step B.
- How a collector finds MCP configurations or framework code (step C), the rules (step D), the
  CycloneDX export (step E) and the Vertex AI and Azure AI Foundry collectors (steps F and G).
- Reading the entries of memory. Only its configuration is read; content is never collected.

## Design

All new attributes default to `None`, which means "not known", and all new relationships carry
`provenance`, as in [ADR 0001](../adr/0001-snapshot-architecture.md).

1. **`mcp_server` node.** A server that provides tools through the Model Context Protocol.
   - `origin`: a `ToolOrigin`, as for tools; who controls the server's code, descriptions and
     results.
   - `transport`: `local_process` (started by the agent host, such as over stdio), `remote` (reached
     over the network) or `in_process`.
   - `caller_authentication`: whether a connection must present credentials of its caller, checked
     by the server.
   - `version_pinned`: whether the exact server version or digest is fixed, so that a changed
     description or tool cannot appear unnoticed.
   - Not kept: URLs, headers, tokens, command lines and environment variables, as for harness tools.
     A remote server's host may be kept as its name only if the collector's spec says so.
2. **`provides`: `mcp_server` to `tool`.** A tool has at most one providing server. An agent still
   reaches the tool by `can_invoke`; the server adds who controls it. A tool's own `origin` stays
   authoritative for rules about the tool; a rule about a server reads the server's attributes.
3. **`delegates_to`: `agent` to `agent`.** The source can hand a task, with its context, to the
   target. Optional edge attributes:
   - `approval`, as for `can_invoke`: who decides, outside the model, whether a delegation runs. The
     existing check that `approval` is only valid for `can_invoke` also accepts `delegates_to`.
   - `acts_with_caller_identity`: whether the target works with the permissions of the end user
     (`true`) or with its own identity (`false`). With `false`, a path through the target can
     reach more than the user may.
   Delegation to an agent outside the snapshot is a gap, not an edge. A cycle is allowed and must not
   loop the path search.
4. **`agent_memory` node.** Content an agent keeps between runs or shares with other agents.
   - `scope`: `session`, `user`, `tenant` or `shared`; whose runs can read what one run writes.
   - `tenant_isolation`, `per_user_authorization`, `separates_untrusted_content`: the same meaning
     as for knowledge sources.
   - `sensitivity`: as for data stores, taken from a manifest, never from content.
   - `retention_limited`: whether entries expire or are bounded.
5. **`reads_memory` and `writes_memory`: `agent` to `agent_memory`.** Two relationships, because
   rules treat writing (poisoning) and reading (use) differently and `access` is only valid for
   `has_role_on`. An agent that writes memory with content from an `external_input` it ingests, and a
   second agent or user session that reads the same memory, form the path to detect.
6. **Validation.** The new endpoints are added to `ALLOWED_ENDPOINTS`, so unknown combinations are
   rejected as now. A node id of each new kind is `mcp/<scope>/<name>` and `memory/<scope>/<name>`,
   with `<scope>` as for other nodes of the collector; ids and names are untrusted and pass through
   `sanitize`.
7. **Version.** Step B raises `schema_version` to `0.8` and regenerates the schemas, following
   [versioning](../versioning.md). A tool built for `0.7` refuses a `0.8` snapshot.
8. **Gaps.** A collector that cannot tell which tools an MCP server provides, whom an agent
   delegates to or what memory an agent uses gives a gap with the scope of the agent, never an
   empty list that reads as "none". The reports say, as they do for agents with gaps, how many agents
   the new rules could not judge.

## Threat model

New inputs: MCP configuration files, framework code and memory configuration, all untrusted. Step C
extends [the threat model](../threat-model/README.md) before reading any of them. A server's tool
descriptions are never collected, because they are prompt content.

## Acceptance criteria

- [x] ADR 0013 records the choice of nodes and relationships over attributes on existing nodes.
- [x] Every attribute above states its meaning and its "not known" case.
- [x] Steps B to G below each name what they take from this specification.
- [x] No code, schema or golden file changes in step A.

## Steps that build on this

| Step | Takes from this specification |
|---|---|
| B. Model | Items 1 to 7, with tests of valid and invalid endpoints, a manifest syntax and the `0.8` schema |
| C. Collect MCP configurations and framework code | Items 1 to 5 and 8, read from files only |
| D. Rules for delegation, memory and outside MCP servers | The attributes of items 1, 3 and 4 and the path of item 5 |
| E. CycloneDX AI bill of materials | `mcp_server` and `agent_memory` as components; needs its own specification |
| F. Google Vertex AI collector | Items 3 to 5 where Vertex agents delegate or keep memory |
| G. Azure AI Foundry collector | The same, for Foundry agents |
