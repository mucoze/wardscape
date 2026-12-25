- Starting a server or asking one over the network from `collect` or `scan`, which never run code.
  The separate `mcp-tools` command below saves a list.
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

- [x] `mcp-tools` lists the tools of a local stdio server in the 2026-07-28 era and by the `initialize`
  fallback, follows pages, and gives up on a silent, exiting or flooding server, stopping its
  process group; `collect` and `scan` start nothing.

