# Specification: rules for delegation, memory and outside MCP servers

Status: accepted. Step D of phase 2 of the [roadmap](../roadmap.md). It reads the facts of
[mcp-delegation-memory.md](mcp-delegation-memory.md), which the model, the collector and the
manifest already carry.

## Problem

The snapshot states which MCP server provides a tool, which agent delegates to which, and which
agent writes or reads which memory, but no rule uses it. The coverage of ASI04, ASI06 and ASI07 in
[coverage.md](../coverage.md) stays open.

## Scope

- Four rules and their mappings.
- Delegation as a route for the two path rules.

## Out of scope

- A role on an MCP server or memory, and authentication of the messages between agents.
- Reading memory entries or tool descriptions, which stays out as in the threat model.

## Design

| Rule | Reports | Pass | Fail | Unknown |
|---|---|---|---|---|
| `mcp_server_not_pinned` | A server that another party controls, or of unknown origin, and that provides tools | `version_pinned` true | false | not stated |
| `delegation_without_caller_identity` | Each `delegates_to` relationship | The target uses the caller's identity, or a person approves each delegation | The target uses its own identity and no person approves | Not stated |
| `memory_poisoned_by_untrusted_input` | Untrusted input or an outside tool that reaches an agent that writes memory another agent reads | The memory separates untrusted content | It does not | The trust of the source, or the separation, is not stated |
| `memory_without_tenant_isolation` | Non-public memory above session scope that an agent reads | Isolation enforced | Not enforced | Not stated; single-tenant memory is not reported |

Servers of the application or the platform, servers that provide no tools, session memory and memory
that nothing reads are not reported. A fact left out is `unknown`, never `pass`.

Delegation joins the influence graph from the delegating agent to the delegate, unless the relationship
has `approval: human`. The two path rules then find a route through a second agent, and a cycle ends
because shortest paths repeat no node. A collection gap on `delegates_to` puts the agent in the list of
agents that the path rules could not judge. A gap on `reads_memory` or `writes_memory` puts it in a
separate list of agents whose memory the two memory rules could not judge, because both rules start
from memory the snapshot shows.

## Acceptance criteria

- Each rule has a passing, failing and unknown case on the service desk example, on which every rule
  reports; the hardened example passes all four.
- A route through a delegation is found, a human-approved delegation stops it, and a cycle ends.
- Each rule is mapped to a risk of the OWASP agentic list, and [coverage.md](../coverage.md) names
  them for ASI04, ASI06 and ASI07.
