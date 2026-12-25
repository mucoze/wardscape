# 0014: One command starts the one server a person names and saves its tool list

Status: accepted. Specified in [mcp-server-tools.md](../specs/mcp-server-tools.md).

## Context

A configuration file names an MCP server but not its tools; only the server answers `tools/list`.
`collect project --mcp-tools DIR` reads lists that someone saved, but saving one meant using another
client. [The MCP collector specification](../specs/mcp-framework-collector.md) says that `collect`
and `scan` run no code, and a scanner that starts every server in a repository would run whatever a
pull request puts in `.mcp.json`.

## Decision

- A separate command, `wardscape mcp-tools --name NAME [--output DIR|FILE] -- COMMAND [ARGS...]`,
  starts the single local server that the person typed after `--`, asks for its tool list over
  stdio and writes the file that `--mcp-tools` reads. It is the only code path that starts a
  program. `collect` and `scan` never do, and no option of theirs can.
- The command reads no configuration file. It runs the typed command and never one found in a
  scanned project, so what runs is what the person chose, with their environment and rights.
- The file holds only each tool's name and its `readOnlyHint` and `destructiveHint`, as booleans.
  Descriptions, titles, schemas and `_meta` are dropped on receipt. A tool whose annotations state
  neither hint, such as only `openWorldHint`, is saved with `destructiveHint` true, the MCP default,
  so it reads as it would from any other client; a tool with no annotations stays unknown.
- Protocol: `server/discover` with version 2026-07-28 in `_meta`. A result is used. An
  unsupported-version error lists versions and the newest from 2026-07-28 on is used. Any other
  error, or no answer in 5 seconds, stops the server and starts it again with `initialize`
  (2025-11-25 and earlier) and `notifications/initialized`. The server is restarted because a server
  on the April 2025 SDK stayed silent on the probe and closed when the same process then got
  `initialize`. `tools/list` follows `nextCursor` up to 20 pages and 1,000 tools. `tools/call` is
  never sent; requests from the server (sampling, elicitation) get a JSON-RPC error, `ping` an empty result.
- Limits: 1 MB per line, 16 MB in total, about 30 seconds in total. The server's stderr is
  discarded. The server runs in its own process group, and the whole group is stopped on success,
  error, timeout and on SIGINT, SIGTERM and SIGHUP. The command needs Linux or macOS and refuses to run elsewhere. Error messages are fixed text and never repeat what the server sent.
- The client is written on `subprocess` and `json`. The official `mcp` SDK 2.4.1 would add
  Starlette, Uvicorn, sse-starlette, PyJWT and OpenTelemetry to a security tool for a few dozen
  lines of protocol.
- Remote servers are not reached. Their lists come from a client that handles their sign-in.

## Consequences

- A person who runs the command trusts that server as much as they would by running it. The README
  and the command's help say so.
- A server can behave differently when wardscape asks than when an agent does; the list is what the
  server claimed at that moment, and a list of a server that varies by caller is still one view.
- A server that does not start with the environment of the shell gives a gap in the saved list's
  place, never a partial list: nothing is written on any error.

## Alternatives rejected

- `collect project --start-servers`: puts code execution in a command that reads untrusted files.
- The `mcp` SDK as a dependency: more supply chain than the protocol needs.
