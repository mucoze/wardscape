# 0013: MCP servers, delegation and memory are nodes and relationships

Status: accepted. Specified in [mcp-delegation-memory.md](../specs/mcp-delegation-memory.md).

## Context

Phase 2 adds rules for delegation between agents, agent memory and outside MCP servers. Today an MCP
server exists only as the `third_party` origin of a tool, delegation does not exist, and memory is
read by no collector. Each could be added as attributes of existing nodes, or as new nodes and
relationships.

## Decision

- An MCP server is a node (`mcp_server`) that `provides` tools. Tools keep their own attributes and
  their `can_invoke` edges from agents.
- Delegation is a relationship `delegates_to` between agents, with `approval` and
  `acts_with_caller_identity` on the edge.
- Agent memory is a node (`agent_memory`) joined to agents by `reads_memory` and `writes_memory`.
- Every new attribute is optional and `None` means unknown, so rules say `unknown` and never `pass`.
- The snapshot version rises to `0.8` when the model is built, in step B.

## Why not attributes

- Several tools share one server, and a rule about an unpinned server would have to repeat the fact
  on each tool, and could disagree with itself.
- Delegation and shared memory join two agents. Only a relationship states which two, and the path
  search needs it to cross from one agent to the other.
- Memory shared by several agents or users has one scope and one isolation setting. As attributes of
  each agent they could differ by mistake.

## Consequences

- The model has three more node kinds and four more relationships, and an older wardscape refuses
  `0.8` snapshots, as [versioning](../versioning.md) says for every change below 1.0.
- Path rules must cope with cycles through delegation.
- `has_role_on` does not end at an MCP server or memory yet. A role on them stays out until a
  collector can read one; it would need its own decision.
- Existing `third_party` tools from remote MCP targets stay valid. Step C may add a server node for
  them without changing their ids.
