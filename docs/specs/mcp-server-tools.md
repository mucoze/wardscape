# Specification: read the tools of MCP servers from saved lists

Status: accepted. Fills the `provides` gap that
[mcp-framework-collector.md](mcp-framework-collector.md) leaves on every MCP server.

## Problem

A configuration file names an MCP server but not its tools. Only the server answers `tools/list`,
and asking it means starting it. Without the tools, `mcp_server_not_pinned` has nothing to judge, an
agent that uses the server keeps a `tools` gap, and `irreversible_tool_without_approval` cannot see
the tools of the server.

## Scope

`wardscape collect project PATH... --mcp-tools DIR` reads the tools of the servers that PATH names
from lists that someone saved earlier. Nothing is started, imported or contacted.

- `DIR/<server name>.json` holds the result of one `tools/list` call of the server of that name, as
  a JSON-RPC response (`result.tools`) or as the bare result (`tools`). The name is compared as it
  is written in the configuration or in the source.
- A file is read up to 5 MB and 1,000 tools. Other files, subdirectories and symbolic links of DIR
  are ignored except as stated under Gaps.
- A list can come from any client: the official SDKs, MCP Inspector, or a script. For a remote
  server that needs a sign-in, use a client that handles it.

## Out of scope

- Starting a server or asking one over the network from `collect` or `scan`, which never run code.
  The separate `mcp-tools` command below saves a list.
- Descriptions, titles, schemas, icons and `_meta`. Keeping a digest of them to detect a changed
  tool is possible later work.
- `openWorldHint`, and tools of servers that CrewAI agents use (their servers are not read).

## Design

**What is kept.** For each tool: `name`, `readOnlyHint` and `destructiveHint`. Everything else is
dropped when the file is read, including `description`, `title`, `inputSchema`, `outputSchema`,
`icons`, `_meta` and any other field. A name goes through `sanitize` and is cut to 200 characters.

**Nodes.** One `tool` node per listed tool, id `tool/<scope>/<server>/<tool>` (both parts cut like
other ids; equal names get `-2`, `-3`), provenance `declared`, and a `provides` edge from the server.
`effect` follows the rule that the Vertex collector already uses, now in
`collectors/mcp_annotations.py`: `readOnlyHint` true is `read`; `destructiveHint` false is `write`;
any other annotations are `irreversible`, because MCP defaults `destructiveHint` to true; no
annotations, or an empty object, leave the effect unknown. The rule reads the whole annotations
object, so a hint that is not kept, such as `openWorldHint`, still counts as "other annotations".

**Gaps.** A server with a list loses its `provides` gap and gets `tool_effects` instead, as with
Vertex: what the tools read, write and send is not listed. A list of zero tools closes `provides`
and needs no `tool_effects`.

- A remote server, or one whose transport is unknown, keeps a `provides` gap that says its list can depend on the credentials used to
  read it, because MCP 2026-07-28 lets `tools/list` vary by caller.
- A file that cannot be read, is too large, is not JSON, has no `tools` array, holds a JSON-RPC
  `error`, has more than 1,000 tools, has a tool without a string name, or has a `nextCursor` (the
  list is only one page) is a gap on `app/<scope>.files` naming the file and the reason, never a
  value. The server keeps its `provides` gap: a partial list is not a list.
- A `.json` file in DIR that matches no server is a gap in the same place. DIR itself that cannot be
  read is an error with exit code 2.

**Agents.** An OpenAI Agents SDK agent gets a `can_invoke` edge to each listed tool of each server
in its `mcp_servers`. Its `tools` gap closes only when every one of those servers has a list, none
of them passes `tool_filter`, and nothing else opened the gap (an element that is not understood, a
changed list, a server not resolved). Otherwise the gap stays.

## Saving a list: `wardscape mcp-tools`

`wardscape mcp-tools --name NAME [--output DIR|FILE] -- COMMAND [ARGS...]` starts the one local server
that COMMAND names, asks for `tools/list` over stdio and prints or writes `{"tools": [...]}`, the
file that `--mcp-tools` reads as `DIR/NAME.json`. `--output DIR` (an existing directory) writes
`DIR/NAME.json`; any other `--output` is the file path itself. It needs Linux or macOS and refuses
to run elsewhere. NAME is a file name of letters, digits, `.`, `_`
and `-`. The protocol, limits and reasons are in
[ADR 0014](../adr/0014-listing-tools-by-starting-a-server.md). Exit code 2 and no file on any error.
Only each tool's name and its two hints are written; a tool with annotations that state neither hint
(for example only `openWorldHint`) is written with `destructiveHint` true, the MCP default, so it
reads as irreversible as it does in a list saved by another client; a tool with no annotations is
written without them and its effect is unknown.

## Threat model

The lists are a new untrusted input; they are listed in the [threat model](../threat-model/README.md).
They are parsed with duplicate keys rejected, bounded in size and count, and never executed. Tool
names reach the report, so they pass through `sanitize` and HTML escaping. Descriptions can carry
instructions aimed at a model; they are never read into the snapshot.

## Acceptance criteria

- [x] `mcp-tools` lists the tools of a local stdio server in the 2026-07-28 era and by the `initialize`
  fallback, follows pages, and gives up on a silent, exiting or flooding server, stopping its
  process group; `collect` and `scan` start nothing.

- [x] Lists recorded from real servers give tool nodes with the effect their hints state.
- [x] A canary in each dropped field is not in the snapshot.
- [x] Every unreadable, partial or unmatched file is a gap without its values.
- [x] A remote server keeps a `provides` gap; a local one loses it.
- [x] An agent's `tools` gap closes only under the conditions above.
- [x] In `examples/support-agents`, `web-search` fails `mcp_server_not_pinned`, `tickets` passes, and
  `delete_ticket` by Triage is unknown under `irreversible_tool_without_approval`.
