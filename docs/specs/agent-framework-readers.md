# Specification: read more agent frameworks and Agents SDK sessions

Status: accepted for parts 1 to 10, all nine framework readers (LangGraph and LangChain, Claude Agent SDK, Strands Agents, Google ADK, Pydantic AI, Microsoft Agent Framework, smolagents, LlamaIndex and Semantic Kernel) included. A later step of phase 2 of the [roadmap](../roadmap.md) that extends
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
the Claude Agent SDK, Strands Agents, Google ADK, Pydantic AI (part 6) and Microsoft Agent Framework
(part 7), smolagents (part 8), LlamaIndex (part 9) and Semantic Kernel (part 10). AutoGen stays a
gap, because Microsoft archived it.

## Out of scope

- Running or importing code, other languages and TypeScript projects (a parser needs an ADR first).
- Values computed at run time, such as a session id taken from a request.
- Reading a framework that is only imported by a name outside the list below.
- A session of a framework other than the OpenAI Agents SDK, and `conversation_id` or
  `previous_response_id` as memory: a run that sets either one keeps the gaps of its agents.

## Design

**Unread frameworks.** The import roots are `pydantic_ai`, `llama_index`, `agent_framework`, `smolagents`,
`autogen_agentchat` and `semantic_kernel`. The gap reason is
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

## Part 4: Strands Agents

The reader is `agent_code/strands.py`. Class and argument names are those of strands-agents 1.71.0
and, for the AgentCore session manager, bedrock-agentcore 1.x; an unknown name is read as no
relationship and never guessed. Files that import `strands` leave the list of unread frameworks.

| In the file | In the snapshot |
|---|---|
| `Agent(...)` of `strands` | `agent`, named by `name`, else `agent_id`, else its variable |
| `@tool` function in `tools` | `tool`, origin `application` |
| a name or module from `strands_tools` or another package in `tools` | `tool`, origin unknown |
| a string, a dict or a list that is not written out in `tools`; `load_tools_from_directory` other than `False`; `agent.tool_registry` | gap `tools` |
| an `Agent`, or `x.as_tool(...)`, in `tools` | `delegates_to` |
| `Swarm([a, b, ...])` or `Swarm(nodes=[...])` | each member `delegates_to` every other member; a list that is not written out, or a member that is not read, adds the gap `delegates_to` to the members that are |
| `GraphBuilder`, `add_node(agent, "id")`, `add_edge("id", "id")` | one `delegates_to` per edge; a node is named by its literal id or by the value `add_node` returned; a node or edge that is not understood adds the gap `delegates_to` to every agent of that builder |
| `session_manager=` of an `Agent` | `agent_memory` read and written by the agent |
| `session_manager=` of a `Swarm`, or `set_session_manager` of a `GraphBuilder` | `agent_memory` read and written by every member |
| `memory_manager=` | `agent_memory` with scope unknown and the gap `scope` |
| `MCPClient(lambda: stdio_client(StdioServerParameters(command=..., args=[...])))` | `mcp_server`, `local_process`, `version_pinned` from the launcher as for a manifest |
| `streamablehttp_client`, `streamable_http_client`, `sse_client` in the lambda, or `MCPClient(url=...)` | `mcp_server`, `remote` |
| an `MCPClient` in `tools` | the server is linked; the agent keeps the gap `tools` |

- *Session scope.* The rule of the Agents SDK sessions, with no in-memory backend: `shared` for a
  literal `session_id` of `FileSessionManager` and `S3SessionManager`, and for a literal
  `session_id` and `actor_id` of the `AgentCoreMemoryConfig` given to `AgentCoreMemorySessionManager`;
  `shared` for a `RepositorySessionManager`, whose repository is not read, only when it is made at
  module level; otherwise unknown with the gap `scope`. Retention is unknown.
- *Gaps of an agent.* An agent states its memory, including that it has none, when its call has no
  positional or unpacked arguments, no `plugins` (a plugin such as `MemoryManager` can add memory)
  and a `session_manager` that is read. Assigning `session_manager` or `memory_manager` to the agent
  later, or a session manager that is not read, keeps the gaps `reads_memory` and `writes_memory`.
  Other session managers, such as `SnapshotSessionManager`, are not read.
- *MCP.* The gap `tools` stays even when `--mcp-tools` has a list for the server, because
  `prefix`, `tool_filters` and reloading change the names an agent sees. The list is still read,
  so the server's tools and their effects are judged. `tools=client.list_tools_sync()` is a list
  that is not written out, so it is a gap too.
- Session ids, bucket names, prefixes, paths, URLs, headers, commands and arguments are read to
  decide and never kept.

## Part 2: LangGraph and LangChain

Checked against `langchain` 1.7.1, `langgraph` 1.3.6, `langgraph-prebuilt` 1.2.0,
`langgraph-supervisor` 0.0.31, `langgraph-swarm` 0.1.0, `langgraph-checkpoint` 4.4.2 and
`langchain-mcp-adapters` 0.3.2. The reader is `agent_code/langgraph.py`; its import roots are
`langgraph`, `langchain`, `langchain_core`, `langgraph_supervisor`, `langgraph_swarm` and
`langchain_mcp_adapters`.

| Source | Snapshot |
|---|---|
| `create_agent(model, tools, name=...)` (`langchain.agents`), `create_react_agent(...)` (`langgraph.prebuilt`, deprecated in favour of `create_agent`) | `agent`, named by a literal `name`, else by the variable it is bound to |
| `tools=[...]` of a function with `@tool`, or a function of the file | `tool`, origin `application` |
| a class of the file, constructed in `tools` | `tool`, origin `application` |
| a dict with a `type`, such as `{"type": "web_search_preview"}` | `tool`, origin `platform`, named by the type when it is a plain identifier other than `function` |
| a class imported from another module, constructed in `tools` | `tool`, origin unknown |
| `ToolNode(...)`, a list that is not written out, `await client.get_tools()`, a call that is not understood, a non-empty `middleware` (it can add and filter tools) | gap `tools` on the agent |
| `create_supervisor(agents=[...], supervisor_name=...)`, with or without `.compile(...)` | an `agent` named by `supervisor_name` (default `supervisor`) with `delegates_to` each listed agent; a list that is not written out is a `delegates_to` gap |
| `create_handoff_tool(agent_name="x")` in the `tools` of an agent | `delegates_to` the agent with `name="x"` in the same `create_swarm(agents=[...])`, or in the file when the agent is in no swarm; no match, several matches or a non-literal name is a `delegates_to` gap; it is not a `tool` |
| an agent passed to `add_node` of a `StateGraph` | gap `delegates_to` on the agent; the file also gives the gap `frameworks`, because the nodes of a hand-built graph (`StateGraph`, `MessageGraph`, `entrypoint`) are not read |
| `checkpointer=` or `store=` on an agent, or on `compile()` | one `agent_memory` per construction of a class whose name ends in `Saver` or `Store` (`InMemorySaver`, `MemorySaver`, `SqliteSaver`, `PostgresSaver`, `RedisSaver`, their async forms, `InMemoryStore`, `PostgresStore`, `RedisStore` and the others, also by `from_conn_string`), named by the variable it is bound to, read and written by the agents it serves |
| `MultiServerMCPClient({...})` with literal connections | one `mcp_server` per key; `transport` `stdio` is `local_process`, the others `remote`; `version_pinned` from `command` and `args` as for `.mcp.json`; connections that are not written out give the gap `frameworks` |

*Memory.* The scope is always unknown, with the gap `memory/<scope>/<name>.scope`, because the
`thread_id` and the namespace of a store are chosen when the graph is invoked. The retention is
unknown. A memory on an agent is read and written by that agent. A memory on `compile()` is read and
written by the agents that the compiled graph runs: for a supervisor, the supervisor and each listed
agent; for a swarm, each listed agent; for a `StateGraph`, each agent added as a node. An agent has
no memory gap when its `checkpointer` and `store` are written out (`None`, `True` and `False` mean
none). A memory that is not written out gives its agent the gaps again. A `compile()` of a graph
that the reader cannot follow, or of a graph with an agent that was not read, and that sets a
checkpointer or a store, keeps the memory gaps of every LangGraph agent, like a run of an unknown
agent in part 1. A `compile` call of anything else, such as `re.compile`, is ignored.

*Out of scope for part 2.* An agent that a node function runs with `invoke`, a graph that is invoked
with a memory in its config, `langchain_classic` agents (`AgentExecutor`), and the `Send` and
`Command(goto=...)` routing of a hand-built graph. A `MultiServerMCPClient` server is not linked to
an agent, because the agent gets its tools from `get_tools()` at run time and keeps a `tools` gap.

## Part 3: Claude Agent SDK

Checked against claude-agent-sdk 0.2.205. `claude_agent_sdk` leaves the list of unread frameworks.
Only names are kept; prompts, ids, URLs, commands, paths, headers and permission-rule arguments are
read to decide and never kept.

| Source | Snapshot |
|---|---|
| `ClaudeAgentOptions(...)` | One `agent`, named by its binding. Every call is one agent, whether or not it is given to `query()` or `ClaudeSDKClient()` in the file, because the options may be passed on from another file. |
| `tools=[...]` and `allowed_tools=[...]` | A platform `tool` for each name (`Read`, `Bash`, `WebFetch` and the other built-in tools), linked by `can_invoke`. A rule such as `Bash(git status:*)` is the tool `Bash`; what is in the parentheses is dropped. Without a literal `tools` list, or with a preset, the agent has the default tools: the gap `tools` stays. `allowed_tools` only approves, so it never closes that gap. |
| `mcp__<server>__<tool>` | Names a tool of that server. It uses the server of the same `mcp_servers` key, or else a server of another file of the run (`.mcp.json`) with that name; without one the agent keeps the gap `tools`. The agent can invoke every tool of the server that is read, not only the one named. |
| `mcp_servers={...}` as a literal dict | Each entry is read like `.mcp.json`: a `command` (type `stdio` or none) is a local process, pinned by the version in its launcher; `sse` and `http` are remote. The tools of such a server stay a gap `provides` until `--mcp-tools` lists them. A value that is not a dict, a path or a dict with unpacked keys keeps the gap `tools`. |
| `create_sdk_mcp_server(name=..., tools=[...])` | An `mcp_server` with transport `in_process` and origin `application`. Its tools are the decorated functions of the list, each a `tool` of origin `application` named by the first argument of its `@tool(...)` decorator, linked by `provides`. The `provides` gap does not apply. A tool that is not a decorated function of the run leaves the gap in place. A saved `--mcp-tools` list for the server is ignored. |
| `agents={name: AgentDefinition(...)}` | One `agent` per subagent, named by its key, with `delegates_to` from the agent. Its `can_invoke` are the names in its `tools`; without a list it takes the tools of its parent and keeps the gap `tools`. Its memory stays a gap. Subagents that are not written out keep the gap `delegates_to`. |
| `resume=`, `session_id=`, `continue_conversation=True` | One `agent_memory` for the stored conversation, read and written by the agent, provenance `declared`. Scope `shared` for a literal id or for `continue_conversation=True`; otherwise unknown, with the gap `memory/<scope>/<name>.scope`. Retention is unknown. An agent without them keeps the gaps `reads_memory` and `writes_memory`, because a client continues its conversation across queries and the CLI keeps memory files that the options do not show. |
| `**arguments`, positional arguments, or a field assigned after the options are made | Not understood: the gaps `tools` and `delegates_to` and the memory gaps stay. Options changed by `dataclasses.replace` or `copy` are not followed. `fork_session` is read as if the conversation were written too. |

## Part 5: Google ADK

Read by `agent_code/adk.py`, checked against google-adk 2.17.1. The import root is `google.adk`;
`from google import adk` and `from google.adk import agents` give module names, and another package
under `google`, such as `google.genai`, is not ADK. Only Python is read, not the YAML agent configs.

| Source | Snapshot |
|---|---|
| `Agent`, `LlmAgent`, `SequentialAgent`, `ParallelAgent`, `LoopAgent` | `agent`, named by `name` |
| A function of the file in `tools=` or `FunctionTool(func=f)` (also `LongRunningFunctionTool`) | `tool`, origin `application`, one node per function |
| `google_search`, `VertexAiSearchTool`, `load_memory`, `PreloadMemoryTool` and the other tools of the library | `tool`, origin `platform` |
| A class defined in the file | `tool`, origin `application` |
| An imported class or function that the run does not resolve | `tool`, origin unknown; a name ending in `Toolset` also gives the gap `tools` |
| `sub_agents=[...]`, `AgentTool(agent=x)` | `delegates_to` |
| `McpToolset` or `MCPToolset` (the deprecated name) with `connection_params=` | `mcp_server`, named by its variable |
| `StdioConnectionParams` or `StdioServerParameters` | `local_process`, `version_pinned` from the launcher |
| `StreamableHTTPConnectionParams`, `SseConnectionParams` (also the old `...ServerParams`) | `remote`, `version_pinned` unknown |
| `Runner(agent=, session_service=, memory_service=)`, `Runner(app=App(root_agent=))` | the services below |
| `InMemoryMemoryService`, `VertexAiMemoryBankService`, `VertexAiRagMemoryService`, `SqliteMemoryService` | `agent_memory`, scope `user` |
| `InMemorySessionService`, `DatabaseSessionService`, `SqliteSessionService`, `VertexAiSessionService` | `agent_memory`, scope unknown with a gap |

- *Why scope `user`.* The ADK memory API takes a `user_id` for every call, so one user's memory is
  not given to another. Retention is unknown.
- *Why a gap for a session service.* State keys that start with `user:` or `app:` outlive a session,
  so the service can hold state of one user or of all users; the scope gap says so.
- *Session service.* The root agent of a runner and every agent below it in `sub_agents` read and
  write it. An agent used as a tool runs with a session service of its own, so it does not.
- *Memory service.* An agent of the runner with `load_memory` or `PreloadMemoryTool` reads it. An
  agent used as a tool shares the memory service of its caller. A runner's agents write it where the
  same file calls `add_session_to_memory`, `add_events_to_memory` or `add_memory` on that service, or
  on something that is not resolved, such as the context of a callback (the call counts for every
  memory service of the file). Otherwise each agent keeps the gap `writes_memory`. An agent without a
  memory tool but with a function of the project, or a tool list that is not read, keeps the gap
  `reads_memory`, because a function can search memory through its tool context.
- *Runs not understood.* A runner whose agent is not read, such as a parameter of a helper, keeps the
  memory gaps of every agent, as for the Agents SDK. A memory service that is not a class above
  keeps the gaps of the runner's agents. `InMemoryRunner`, which makes both services itself, is not
  read.
- *Kept.* Only names. Prompts, `instruction`, ids, URLs, project and location, commands, arguments,
  environment and headers are read to decide and never kept.

## Part 6: Pydantic AI

Read by `agent_code/pydantic_ai.py`, checked against pydantic-ai-slim 2.84.0 and fastmcp-slim 4.2.11.
The import root is `pydantic_ai`. Pydantic AI 2 removed `MCPServerStdio`, `MCPServerSSE` and
`MCPServerStreamableHTTP` for `MCPToolset`, so only `MCPToolset` is read.

| Source | Snapshot |
|---|---|
| `Agent(...)` and `Agent[Deps, Out](...)` | `agent`, named by `name`, else its variable; an argument after `model` by position, or unpacked arguments, keep the gaps `tools` and `delegates_to` |
| A function of the file in `tools=`, `Tool(f)`, `Tool.from_schema(function=f)`, `@agent.tool`, `@agent.tool_plain`, `agent.tool(f)` | `tool`, origin `application`, linked to the agent |
| `FunctionToolset([...])` and `@toolset.tool` in `toolsets=` | the same tools, linked to each agent that lists the toolset; `CombinedToolset([...])` lists its members |
| `duckduckgo_search_tool()`, `tavily_search_tool()` and the other `common_tools`; the capabilities `WebSearch`, `WebFetch`, `XSearch`, `ImageGeneration`; `NativeTool(WebSearchTool())` and the other native tools | `tool`, origin `platform` |
| A name imported from another package | `tool`, origin unknown |
| `MCPToolset(client)` | `mcp_server`, named by `id` or its variable. A URL, `StreamableHttpTransport`, `SSETransport` and `WSTransport` are `remote`; a script path, `StdioTransport`, `NpxStdioTransport`, `UvxStdioTransport` and the other stdio transports are `local_process`, `version_pinned` from the launcher as for `.mcp.json` (`from_package` of `UvxStdioTransport` is the package); `FastMCP(...)` is `in_process`, origin `application`; `Client(x)` is read as `x` |
| The `MCP(url=...)` capability, `NativeTool(MCPServerTool(...))` | `mcp_server`, `remote` |
| A tool function that calls `run`, `run_sync`, `run_stream` or `iter` of another agent of the run | `delegates_to` from the agent that holds the tool |

- *Gaps.* The agent keeps the gap `tools` for a server (its tools are listed by `--mcp-tools`), a
  list that is not written out (a name, a call, `load_mcp_toolsets`), a toolset function or
  `@agent.toolset`, a wrapper that can filter, prefix or rename tools (`.prefixed()`, `.filtered()`,
  `.renamed()`, `PrefixedToolset(...)` and the other wrappers; what they hold is still linked), a
  workspace capability (`LocalWorkspace`, `WindowsWorkspace`) and every capability that is not a
  known one: `Thinking`, `Caching`, `Instrumentation` and the other capabilities that change only
  how a run is made are read as no tools.
- *Memory.* Pydantic AI has no session object: a run takes `message_history`. Memory is not read,
  so the gaps `reads_memory` and `writes_memory` stay.
- *Delegation.* It is read from the body of a tool that the same file defines. A tool that is
  imported from another file, or that runs an agent given as a parameter, is not followed.
- *Not read.* `Agent.from_spec` and `Agent.from_file` give the gap `frameworks`, as does a tool
  registered on an agent that the run does not read (`@imported_agent.tool`).
- *Kept.* Only names. Prompts, `instructions`, model names, ids of the run, URLs, headers,
  commands, arguments, environment and paths are read to decide and never kept.

## Part 7: Microsoft Agent Framework

Read by `agent_code/agent_framework.py`, checked against agent-framework-core 1.29.0 and
agent-framework-orchestrations 1.29.0. The import roots are `agent_framework` (with its
submodules) and `agent_framework_orchestrations`. The agent class of the 0.x releases, `ChatAgent`,
is not read: a file that imports it gives the gap `frameworks`.

| Source | Snapshot |
|---|---|
| `Agent(client, instructions, name=...)`, `RawAgent(...)` and `client.as_agent(...)` | `agent`, named by `name`, else `id`, else its variable; a positional argument after `instructions`, or unpacked arguments, keep the gaps `tools` and `delegates_to` |
| A function of the file in `tools=` (one tool needs no list), `FunctionTool(func=f)`, `@tool` | `tool`, origin `application`, linked to the agent |
| `default_options={"tools": [...]}` when `tools=` is absent | the same tools; options that are not a dict written out give the gap `tools` |
| `client.get_web_search_tool()`, `get_code_interpreter_tool()`, `get_file_search_tool()`, `get_image_generation_tool()`, `get_shell_tool()` | `tool`, origin `platform`, named `web_search`, `code_interpreter`, `file_search`, `image_generation` and `shell` |
| A name imported from another package | `tool`, origin unknown |
| `MCPStdioTool(name, command, args=[...])` | `mcp_server`, `local_process`, `version_pinned` from the launcher as for `.mcp.json` |
| `MCPStreamableHTTPTool(name, url)`, `MCPWebsocketTool`, `client.get_mcp_tool(name=, url=)` | `mcp_server`, `remote` |
| `x.as_tool()` in `tools` | `delegates_to` the agent `x` |
| `SequentialBuilder(participants=[a, b, c])` | `a` delegates to `b`, `b` to `c` |
| `GroupChatBuilder(..., orchestrator_agent=m)`, `MagenticBuilder(..., manager_agent=m)` | `m` delegates to each participant; with `selection_func` or a manager that is not an agent there is no edge |
| `HandoffBuilder(participants=[...])` with `add_handoff(source, [targets])` | one edge per handoff; without `add_handoff` every participant delegates to every other |
| `WorkflowBuilder(start_executor=a)` with `add_edge`, `add_chain`, `add_fan_out_edges`, `add_fan_in_edges` | one edge per pair of agents; `AgentExecutor(agent)` is the agent |
| `ConcurrentBuilder(participants=[...])` | agents only; they run side by side and do not hand work to each other |

- *Gaps.* The agent keeps the gap `tools` for an MCP tool (its tools are listed by `--mcp-tools`),
  a list that is not written out, non-empty `context_providers` (a provider can add tools to each
  run), and a `run` or `run_stream` call with `tools=` (tools of one run). A run with `tools=` of an
  agent that is not read gives the gap `frameworks`. Participants that are not written out, an edge
  to an executor that is not an agent, and `add_switch_case_edge_group` or
  `add_multi_selection_edge_group` (the conditions decide the target) give the gap `delegates_to`
  to every agent of that workflow that the reader knows.
- *Memory.* Sessions (`AgentSession`, `create_session()`) and history providers are not read, so the
  gaps `reads_memory` and `writes_memory` stay.
- *Out of scope.* Workflows made of custom `Executor` classes, `@executor` functions and the
  functional `@workflow`; an agent that a handler runs with `run`; declarative agents (YAML);
  `workflow.as_agent()`, which wraps a workflow and is not counted as an agent.
- *Kept.* Only names. Instructions, descriptions, ids of the run, model names, URLs, headers,
  commands, arguments, environment and paths are read to decide and never kept.

## Part 8: smolagents

Read by `agent_code/smolagents.py`, checked against smolagents 1.26.0. The import root is
`smolagents`. A subclass of `CodeAgent`, `ToolCallingAgent` or `MultiStepAgent` is not read.

| Source | Snapshot |
|---|---|
| `CodeAgent(tools, model, ...)`, `ToolCallingAgent(tools, model, ...)` | `agent`, named by `name`, else its variable; a positional argument after `model`, or unpacked arguments, keep the gaps `tools` and `delegates_to` |
| A function decorated with `@tool`, a class of the file that extends `Tool` and is called in `tools` | `tool`, origin `application`, linked to the agent; a function without `@tool` is not a tool, and gives the gap `tools` |
| `DuckDuckGoSearchTool()` and the other tools of the library | `tool` named as the agent calls it (`web_search`, `visit_webpage`, `wikipedia_search`, `user_input`, `final_answer`, `transcriber`), origin unknown |
| `Tool.from_space(..., name="x")` | `tool`, origin `third_party`; `from_hub`, `from_langchain`, `from_gradio` and `from_code` give the gap `tools` |
| `add_base_tools=True` | `web_search` and `visit_webpage`, and for `ToolCallingAgent` also `python_interpreter`; a value that is not written out gives the gap `tools` |
| `managed_agents=[a, b]` | `delegates_to` each; a list that is not written out gives the gap `delegates_to` |
| `CodeAgent(...)` | `tool` `python_executor`, origin `application`, effect `code_execution`, one per agent |
| `PythonInterpreterTool()` and `add_base_tools` of a `ToolCallingAgent` | `tool` `python_interpreter`, origin `application`, effect `code_execution` |
| `MCPClient(StdioServerParameters(command, args))` | `mcp_server`, `local_process`, `version_pinned` from the launcher as for `.mcp.json` |
| `MCPClient({"url": ...})` | `mcp_server`, `remote`; any other parameters leave transport and pin unknown |
| `ToolCollection.from_mcp(params)` | the same as `MCPClient` |

- *Servers of an agent.* An agent has the tools of a server when `tools=` is `client.get_tools()`,
  `collection.tools` or the name that `with MCPClient(...) as tools` binds, alone, unpacked with `*`
  in a list or added with `+`. Their names come from `--mcp-tools`; otherwise the agent keeps the
  gap `tools`. An `MCPClient` of a list of servers is not read and gives the gap `frameworks`.
- *Code execution.* The code that the model writes runs in the interpreter of the library when
  `executor_type` is absent or `"local"`. That interpreter limits imports and is no sandbox, so
  `additional_authorized_imports=["*"]` (or `authorized_imports=["*"]` of `PythonInterpreterTool`)
  gives `file_access` `full` and `network_access` `open`. Every other `CodeAgent`, including those
  with `executor_type` `docker`, `e2b`, `modal` or `blaxel` or an `executor=` of their own, keeps
  both values unknown, because how a container or remote sandbox is bounded is not in the source of
  the agent. The rule `unconfined_code_execution` then fails or gives unknown as for other tools.
- *Gaps.* A relationship assigned after creation (`agent.tools[...] =`, `agent.managed_agents =`)
  keeps the gap `tools` or `delegates_to`.
- *Memory.* `agent.memory` and `run(reset=False)` are not read, so the gaps `reads_memory` and
  `writes_memory` stay.
- *Out of scope.* Subclasses of the agent classes, `CodeAgent.from_hub` and `from_dict`, the
  Gradio UI, and the tools that `managed_agents` of an agent bring to its manager.
- *Kept.* Only names. Prompts, `instructions`, descriptions, model names, URLs, headers, commands,
  arguments, environment, `executor_kwargs` and the names of authorized imports are read to decide
  and never kept.

## Part 9: LlamaIndex

Read by `agent_code/llama_index.py`, checked against llama-index-core 0.14.26 and
llama-index-tools-mcp 0.7.0. The import root is `llama_index`. This is the first reader that states
knowledge: `agent.knowledge_known` removes the gap `knowledge` from its agents, and a retrieval tool
adds `retrieves_from` to a `knowledge_source`. A subclass of the agent classes is not read.

| Source | Snapshot |
|---|---|
| `FunctionAgent(...)`, `ReActAgent(...)`, `CodeActAgent(...)`, `AgentWorkflow.from_tools_or_functions(tools, ...)` | `agent`, named by `name`, else its variable; a positional argument keeps the gaps `tools` and `delegates_to`, except the tools of `from_tools_or_functions` |
| A function of the file in `tools`, `FunctionTool.from_defaults(fn=f, name="x")` | `tool`, origin `application`; a `name` that differs from the function is a tool of its own; a tool that has no name and no function of the file gives the gap `tools`; `tool_retriever=` gives the gap `tools` |
| `SomeToolSpec().to_tool_list()` of another package | `tool` named by the spec, origin unknown |
| `CodeActAgent(code_execute_fn=...)` | `tool` `code_execute`, origin `application`, effect `code_execution`, file and network access unknown because the function is not bounded in the source |
| `AgentWorkflow(agents=[...])` | for each agent, `delegates_to` and a handoff to the other agents of the list that its `can_handoff_to` names, or to all of them when it states none; `can_handoff_to=[]` is none |
| A function tool whose body calls `agent.run(...)`, `FunctionTool.from_defaults(async_fn=agent.run)` | `delegates_to` that agent, and the tool stays a tool |
| `QueryEngineTool` and `RetrieverTool` over `index.as_query_engine()`, `as_retriever()` or `as_chat_engine()` of an index that the file builds (`VectorStoreIndex.from_documents(...)`, `load_index_from_storage(...)` and the other `...Index` classes) | `tool` named by `name` or `metadata=ToolMetadata(name=)`, else `query_engine_tool` or `retriever_tool`, and `retrieves_from` a `knowledge_source` `index/<scope>/<variable>` with the gap `content`, because the documents are not read |
| `McpToolSpec(BasicMCPClient(command, args=[...]))` | `mcp_server`, `local_process`, `version_pinned` from the launcher as for `.mcp.json`; `allowed_tools=` marks the server as filtered |
| `McpToolSpec(BasicMCPClient("https://..."))`, `get_tools_from_mcp_url(url)`, `aget_tools_from_mcp_url(url)` | `mcp_server`, `remote`; any other client leaves transport and pin unknown |

- *Servers of an agent.* An agent has the tools of a server when `tools=` is `spec.to_tool_list()`,
  `await spec.to_tool_list_async()` or the url call, alone, held in a variable, unpacked with `*` in
  a list or added with `+`. Their names come from `--mcp-tools`; otherwise the agent keeps the gap
  `tools`.
- *Knowledge.* A query engine or retriever that is not made from an index of the file (an index that
  another file defines, a router or sub-question engine) gives the agent the gap `knowledge`. The
  index gets no property, so the rules about tenants, per-user authorization and untrusted content
  judge it as unknown.
- *Handoffs.* A workflow whose `agents` list is not written out, or has an agent that is not read,
  gives every agent of the file the gap `delegates_to`; so does a `can_handoff_to` that is not a list
  of strings, or one in a file without a workflow.
- *Memory.* `Memory`, `ChatMemoryBuffer` and the `Context` of a run are not read, so the gaps
  `reads_memory` and `writes_memory` stay.
- *Out of scope.* Subclasses of the agent classes, the
  indexes of other files and the contents of documents and readers.
- *Kept.* Only names. Prompts, descriptions, model names, URLs, headers, commands, arguments,
  environment, paths of document readers and the stores of an index are read to decide and never
  kept.

## Part 10: Semantic Kernel

Read by `agent_code/semantic_kernel.py`, checked against semantic-kernel 1.48.0. The import root is
`semantic_kernel`. Agents get their tools as plugins, in `plugins=` or in the `Kernel` they are given.
Memory (chat threads, memory plugins) is not read, so the memory gaps stay, and so does the gap
`knowledge`. A subclass of the agent classes is not read.

| Source | Snapshot |
|---|---|
| `ChatCompletionAgent(...)` | `agent`, named by `name`, else its variable |
| `AzureAIAgent`, `AzureAssistantAgent`, `OpenAIAssistantAgent`, `OpenAIResponsesAgent`, `AzureResponsesAgent`, `BedrockAgent`, `CopilotStudioAgent` | `agent` that also keeps the gap `tools`, because the service can hold tools that the source does not state |
| An object of a class of the file in `plugins=` (a list, or the values of a dictionary), `KernelPlugin.from_object(...)` of one | `tool`, origin `application`, one tool for the class |
| `KernelPlugin(name, ...)`, `KernelPlugin.from_directory(...)`, `KernelPlugin.from_python_file(...)` | `tool` named by the plugin; origin `application` only for the first |
| `TimePlugin()` and other plugins of the library or of another package | `tool` named by the class, origin unknown |
| `SessionsPythonTool(...)` | `tool` with the effect `code_execution`; file and network access unknown because the session pool is not bounded in the source |
| `MCPStdioPlugin(name, command, args=[...])` | `mcp_server`, `local_process`, `version_pinned` from the launcher as for `.mcp.json` |
| `MCPSsePlugin`, `MCPStreamableHttpPlugin`, `MCPWebsocketPlugin` | `mcp_server`, `remote`; pin unknown |
| `SequentialOrchestration(members=[...])` | `delegates_to` from each member to the next |
| `HandoffOrchestration(members, handoffs)` with `OrchestrationHandoffs().add(a, b)` and `.add_many(a, [b])`, or a dictionary | `delegates_to` and a handoff for each connection; an agent or its `name` can be the end of one |
| `ConcurrentOrchestration`, `GroupChatOrchestration`, `MagenticOrchestration`, `AgentGroupChat` | none for the first (members run side by side); the gap `delegates_to` on each member of the others, because a manager that is not an agent picks who speaks |

- *Kernels.* `kernel=Kernel(plugins=[...])`, held in a variable or written in the call, gives the
  agent its plugins, and so do `kernel.add_plugin(x)` and `kernel.add_plugins([...])` on it. A kernel
  that is not made in the file, `add_function`, `add_functions` and `add_plugin_from_openapi` on it,
  and plugins added to `agent.kernel` after the agent is built give the gap `tools`.
- *Servers of an agent.* The tools of an MCP plugin come from `--mcp-tools`; without a list the
  agent keeps the gap `tools`. `load_tools=` marks the server as filtered.
- *Delegation by a plugin.* A plugin class of the file whose methods call `get_response`,
  `invoke` or `invoke_stream` on another agent of the file is delegation, and the plugin stays a
  tool.
- *Unresolved.* Members or handoffs that are not written out, or name an agent that is not read,
  give the gap `delegates_to`: on the members that are read, or on every agent of the file where the
  members themselves are not known.
- *Out of scope.* Subclasses of the agent classes, `Kernel` functions that are prompts, OpenAPI
  plugins, text memory and vector store search functions, the AutoGen agent wrapper, and agents
  served as MCP servers.
- *Kept.* Only names. Instructions, descriptions, model names, URLs, headers, commands, arguments,
  environment and paths of plugin directories are read to decide and never kept.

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
- [x] Part 4: a file of Strands Agents gives agents, tools, delegation, memory and MCP servers as
  the table above states, and none of the canary values of its prompts, ids, URLs, commands and
  paths is in the snapshot; `examples/support-agents/desk.py` has a passing, a failing and an
  unknown case.
- [x] Part 2: a file with `create_agent`, a supervisor, a swarm, a checkpointer and an MCP client
  gives the nodes and edges of the table above, and a canary in a prompt, id, URL, command or path is
  not in the snapshot.
- [x] Part 3: the Claude Agent SDK is read as its table states: a canary in a prompt, id, URL,
  command or path is not in the snapshot, and `examples/support-agents/ops_assistant.py` gives
  passing, failing and unknown cases.
- [x] Part 5: a file of Google ADK gives agents, tools, delegation, MCP servers and the memory of a
  runner as the table above states; the tests, with a canary in prompts, ids, URLs, commands and
  paths, are in `tests/unit/test_agent_adk.py`, and `examples/support-agents/catalog_assistant.py`
  has a passing, a failing and an unknown case.
- [x] Part 6: a file of Pydantic AI gives agents, tools, delegation and MCP servers as the table above
  states, and a canary in prompts, ids, URLs, commands and paths is not in the snapshot; the tests
  are in `tests/unit/test_pydantic_ai_reader.py`, and `examples/support-agents/claims_desk.py` has
  a passing, a failing and an unknown case of `mcp_server_not_pinned`.
- [x] Part 7: a file of Microsoft Agent Framework gives agents, tools, delegation and MCP tools as the
  table above states, and a canary in prompts, ids, URLs, commands and paths is not in the snapshot;
  the tests are in `tests/unit/test_agent_framework_reader.py`, and
  `examples/support-agents/returns_desk.py` has a passing, a failing and an unknown case of
  `mcp_server_not_pinned`.
- [x] Part 8: a file of smolagents gives agents, tools, managed agents, MCP clients and the code
  execution of a `CodeAgent` as the table above states, and a canary in prompts, URLs, commands,
  imports and `executor_kwargs` is not in the snapshot; the tests are in
  `tests/unit/test_smolagents_reader.py`, and `examples/support-agents/ledger_desk.py` has a passing,
  a failing and an unknown case of `mcp_server_not_pinned` and a failing case of
  `unconfined_code_execution`.
- [x] Part 9: a file of LlamaIndex gives agents, tools, handoffs, MCP servers and the knowledge
  sources of retrieval tools as the table above states, and a canary in a prompt, a description, a
  document path and an MCP launcher argument is not in the snapshot; the tests are in
  `tests/unit/test_llama_index_reader.py`, and `examples/support-agents/policy_desk.py` has a
  passing, a failing and an unknown case of `mcp_server_not_pinned`.
- [x] Part 10: a file of Semantic Kernel gives agents, plugins, MCP plugins and delegation as the
  table above states, and a canary in an MCP launcher argument and an instruction is not in the
  snapshot; the tests are in `tests/unit/test_semantic_kernel_reader.py`, and
  `examples/support-agents/intake_desk.py` has a passing, a failing and an unknown case of
  `mcp_server_not_pinned`.
