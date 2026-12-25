# Specification: read more agent frameworks and Agents SDK sessions

[mcp-framework-collector.md](mcp-framework-collector.md). It fills the model of
[mcp-delegation-memory.md](mcp-delegation-memory.md) and adds no snapshot attribute.

## Problem

`collect project` reads two frameworks. A project built with any other framework gives only the
`app` node, no gap and exit 0 even with `--fail-on-unknown`, so a scan states that nothing applies
when it has read nothing. And the OpenAI Agents SDK keeps its memory in sessions, which are passed
to a run, so every agent of that SDK keeps the gaps `reads_memory` and `writes_memory` although the
code states them.

## Scope

**Part 1 (this step).**

1. A package `collectors/agent_code/` with a shared base (imports, name bindings, lists, the
   relationships that agent frameworks write as constructor arguments) and one reader per framework
   (`openai_agents.py`, `crewai.py`). A reader added later is one more module and one more entry in
   the list of readers, and leaves the list of unread frameworks.
2. A gap `app/<scope>.frameworks` for every file that imports a framework in the list below that no
   reader covers. The reason names the framework and the file, never a value.
3. `from <module> import <name>` resolves to a module-level binding of another Python file of the
   same run.
4. Agents SDK sessions as `agent_memory` nodes, linked to the agents of the runs that use them.

**Parts 2 to 5**, each its own step with a mapping table in this document: LangGraph and LangChain,
the Claude Agent SDK, Strands Agents and Google ADK. Pydantic AI, LlamaIndex, Microsoft Agent
Framework, smolagents, AutoGen and Semantic Kernel stay gaps until someone asks.

## Out of scope

- Running or importing code, other languages and TypeScript projects (a parser needs an ADR first).
- Values computed at run time, such as a session id taken from a request.
- Reading a framework that is only imported by a name outside the list below.
- A session of a framework other than the OpenAI Agents SDK, and `conversation_id` or
  `previous_response_id` as memory: a run that sets either one keeps the gaps of its agents.

## Design

`<file>: imports <framework>, which wardscape does not read, ...`; several files join into one
reason. A file that imports a read framework as well is read for that framework.

**Imports between files.** Only files that the run found under the given directories are indexed by
dotted path (`pkg/shared.py` and `pkg/shared/__init__.py` answer to `pkg.shared`). A relative import
resolves from the file's own package and never above the given directory. Symbolic links are never
found, a path with a part that is not an identifier is never resolved, and two files with one
dotted path resolve to neither. The names offered are the module-level bindings of agents, MCP
servers, sessions and tools of a file that imports a read framework, and, from such a file, the
names it imported from other files of the run. Files that import each other
resolve what they can, and a chain of more than 32 files read at once stops resolving; the rest is
a gap on the agent as before. Files of two given directories with one relative name are both read.

**Sessions.** Each construction of `SQLiteSession`, `AsyncSQLiteSession`, `AdvancedSQLiteSession`,
`SQLAlchemySession`, `RedisSession`, `MongoDBSession`, `DaprSession`, `OpenAIConversationsSession`,
`OpenAIResponsesCompactionSession` and `EncryptedSession`, and a `from_*` method of one of them, is
one `agent_memory` node, provenance `declared`, named by the variable it is bound to. A wrapper and
the session it wraps are two constructions and two nodes.

- *Readers and writers.* `Runner.run`, `run_sync` and `run_streamed` with `session=`, and
  `agent.as_tool(session=...)`, link the starting agent (the wrapped agent for `as_tool`) and every
  agent it reaches by `handoffs`, with `reads_memory` and `writes_memory`. An agent used as a tool
  runs on its own and does not share the session.
- *Backend.* `memory` for an SQLite session without a path or with `:memory:` and for a URL of
  in-memory SQLite; `stored` for a file, any other URL, Redis, MongoDB, Dapr and a conversation of
  OpenAI; otherwise unknown. A wrapper takes the backend of the session it wraps.
- *Scope.* `shared` for a literal session id on a stored backend, for an in-memory SQLite made at
  module level, and for an unknown backend with a literal id made at module level (either way
  every run shares it); `session` for an in-memory SQLite made inside a function; otherwise
  unknown, with the gap `memory/<scope>/<name>.scope`, as for Bedrock `memoryId`.
- *Retention.* `retention_limited` is true for a literal `ttl` above zero and for
  `EncryptedSession`; otherwise unknown.
- *Gaps of an agent.* An agent loses `reads_memory` and `writes_memory` only when a session links
  it and no run that reaches it sets a `session`, `conversation_id` or `previous_response_id` that is
  not understood, or unpacks arguments it cannot read. A run without any of them is understood.
- *Runs of an unknown agent.* A run that sets a session, `conversation_id`, `previous_response_id`
  or unpacked arguments, and whose starting agent is not read (a parameter of a helper, a
  container lookup), could give any agent memory, so no agent of the project loses its gaps.
- *Names.* A name that a file assigns more than once, takes as a parameter or also imports is not
  followed to any value: a run that uses it is not understood, and a `tools`, `handoffs` or crew
  `agents` list or a server `params` held in it is a gap. An imported name is not used where the file
  assigns it or a parameter has its name.
- Session ids, paths, URLs, keys and `ttl` values are read to decide and never kept.

## Acceptance criteria

- [x] The tests of `collect project` pass without a change to a test that does not concern the
  example project.
- [x] A file that imports each framework of the list gives the gap `frameworks` naming it and the
  file; a project of read frameworks gives none.
- [x] A name imported from another file of the run is resolved; a path with `..`, a link or a file
  outside the directory is not.
- [x] Each session class is one `agent_memory`; scope and retention follow the table above; a
  canary in an id, path, URL or key is not in the snapshot.
- [x] The example project's `Triage` and `Billing` read and write the session of `triage.py` and no
  longer have a memory gap.
