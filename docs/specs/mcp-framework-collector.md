# Specification: collect MCP configurations and agent framework code

Status: accepted. Step C of phase 2 of the [roadmap](../roadmap.md). It fills the model of
[mcp-delegation-memory.md](mcp-delegation-memory.md) from local files, with no network access.

## Problem

Teams that build agents with an MCP client or an agent framework have no cloud account to read.
Their architecture is in two kinds of files: MCP configuration files and Python source code. Without
a collector, those teams write the whole manifest by hand.

## Scope

`wardscape collect project PATH...` reads files and directories and prints a snapshot, like the other
`collect` commands, with `--manifest` and `--output`.

- **MCP configuration files**: `.mcp.json`, `mcp.json` and `claude_desktop_config.json`. The servers
  are the entries of `mcpServers`, or of `servers` as VS Code writes it.
- **Agent framework code**: Python files that import the OpenAI Agents SDK (`agents`) or CrewAI
  (`crewai`). Files that import neither are ignored, except that a file of another known agent
  framework is a gap (see [agent-framework-readers.md](agent-framework-readers.md)).
- A directory is searched without following symbolic links, skipping `.git`, `node_modules`,
  virtual environments and `__pycache__`, up to 2,000 files; more become a gap. A JSON file over
  5 MB and a Python file over 1 MB are not read and become a gap.

## Out of scope

- Running or importing any code. Python files are parsed to a syntax tree and nothing else.
- Frameworks other than the two above, other languages, and values computed at run time. The
  [agent framework readers](agent-framework-readers.md) specify the frameworks that follow, and
  give a gap to a file of a framework that is not read.
- Which tools an MCP server provides (`provides`) unless a saved list is given with `--mcp-tools`
  ([mcp-server-tools.md](mcp-server-tools.md)). Without one it needs a running server and stays a gap.
- Which agent uses which MCP server: the model has no such relationship. An agent that uses a
  server keeps a `tools` gap.
- Memory of any other store than CrewAI crew memory and the sessions of the OpenAI Agents SDK; the
  [agent framework readers](agent-framework-readers.md) specify the sessions.

## Design

**Ids.** `<scope>` is the name of the first path (the file stem for a file), cut to letters, digits,
`-` and `_`. A node id is `app/<scope>`, `agent/<scope>/<name>`, `tool/<scope>/<name>`,
`mcp/<scope>/<name>` or `memory/<scope>/<name>`, with the name cut the same way. Two different
things that would get one id get `-2`, `-3` in file and line order.

**MCP servers.** One `mcp_server` node per entry, provenance `declared`.

- `transport`: `local_process` for a `command`, `remote` for a `url` or a `type` of `http`, `sse` or
  `streamable-http`; both given, or neither, is unknown.
- `version_pinned`, from the launcher of a `local_process`: for `npx`, `bunx`, `uvx` and `pipx run`,
  true for an exact version (`pkg@1.2.3`, `pkg==1.2.3`) and false for none, `latest` or a range; for
  `docker run` and `podman run`, true for a digest, false for no tag or `latest`, unknown for
  another tag, because tags can move. Any other command is unknown.
- `origin`, `caller_authentication`: always unknown. A package from a registry can be the team's own,
  and a header in the file authenticates the agent host, not the caller.
- Never kept: URLs, headers, environment variables, arguments, commands and package names. Entries
  with the same name in two files that differ in an attribute leave it unknown with a gap.
- Each server has the gap `provides`, because its tools are not read, unless `--mcp-tools` gives a
  list for it ([mcp-server-tools.md](mcp-server-tools.md)).

**Agents** (`agent` nodes, contained by the `app` node), per framework:

| | OpenAI Agents SDK | CrewAI |
|---|---|---|
| Agent | `Agent(...)`, named by `name` or its variable | `Agent(...)`, named by `role` or its variable |
| Tools | `tools=[...]`: functions with `@function_tool`, hosted tool classes such as `WebSearchTool` | `tools=[...]`: functions with `@tool`, tool classes |
| Delegation | `handoffs=[...]`, `handoff(x)` and `x.as_tool()` in `tools` | `allow_delegation=True`: to the other agents of its `Crew(agents=[...])` |
| Memory | sessions, see [agent-framework-readers.md](agent-framework-readers.md) | `Crew(memory=True)`: one `agent_memory` of scope `shared`, read and written by the agents of the crew |

Tool origin is `application` for a function or class defined in the project, `platform` for the
hosted tools of the OpenAI Agents SDK, and unknown for a class imported from elsewhere. A tool's
`effect` is unknown. Only names, the `mcp_servers`, `tools`, `handoffs`, `agents`, `process`,
`allow_delegation` and `memory` arguments are read; prompts, instructions, goals, backstories,
models and descriptions are never read, and string values other than names are discarded.

**Gaps.** The collector reports a gap for every relationship that it covers but cannot state, so a
manifest can close it:

- Every agent: `users`, `inputs`, `identity`, `models` and `knowledge`; `reads_memory` and
  `writes_memory` unless CrewAI memory or an Agents SDK session was read.
- Every tool: `reads`, `writes` and `sends_to`.
- `tools` of an agent that uses an MCP server without a saved list (see
  [mcp-server-tools.md](mcp-server-tools.md)), that has an element in `tools` that is not
  understood, or whose `tools`, `handoffs` or `mcp_servers` are changed after its creation.
- `delegates_to` of an agent with an unresolved `handoffs` element, with `allow_delegation` that is
  not a literal, outside any resolved crew, or in a crew whose `process` is not `Process.sequential`.
- A file that cannot be read, parsed or understood, as a gap `app/<scope>.files` that names the
  path relative to the given one and never a value.

A supplemented manifest closes `delegates_to`, `reads_memory`, `writes_memory` and `provides` gaps
when it states at least one such relationship for the same source.

## Threat model

Both file kinds are untrusted and may come from a pull request. The
[threat model](../threat-model/README.md) lists the mitigations: no code runs; sizes, file counts
and depth are bounded; secrets in `env` and headers are not kept; tests place canary values in every
dropped field.

## Acceptance criteria

- [x] The command reads the example project and gives a valid snapshot that `scan` accepts.
- [x] A canary placed in `env`, headers, URLs, arguments, prompts and descriptions is not in the
  snapshot.
- [x] Unresolved or dynamic input gives a gap, never an empty list.
- [x] A file that imports and executes code at import time is never executed.
- [x] A symbolic link, an oversized file and a deeply nested expression do not stop the run or leave
  the directory.
