# Read MCP servers and agent code from files

`collect project` reads local files and makes no network connection. It never imports or runs the
code it reads, and it keeps no URL, header, environment variable, argument, prompt or description:

```console
$ uv run wardscape collect project examples/support-agents -o snapshot.json
$ uv run wardscape scan snapshot.json
```

It reads `.mcp.json`, `mcp.json` and `claude_desktop_config.json` (the entries of `mcpServers` or
`servers`), and Python files that use one of the frameworks below. A name imported from another file
under the given directory is resolved. A session id, path or URL is read to decide the scope and
never kept.

| Framework | What is read |
|---|---|
| OpenAI Agents SDK | Agents, their tools, delegation (`handoffs`, `as_tool`) and sessions (`SQLiteSession`, `RedisSession`, `EncryptedSession` and the others), which a `Runner` call with `session=` gives to the starting agent and the agents it hands off to |
| CrewAI | Agents, their tools, delegation (`allow_delegation`) and crew memory |
| Strands Agents | Agents, their tools, delegation (`Swarm` and `GraphBuilder`), session and memory managers and `MCPClient` servers |
| LangChain, LangGraph | Agents, their tools, delegation (supervisors and swarm handoff tools), checkpointers and stores (whose scope stays unknown, because the `thread_id` is chosen when the graph is invoked) and the servers of a literal `MultiServerMCPClient({...})` |
| Claude Agent SDK | Agents, their tools, stored conversations (`resume=`, `session_id=`, `continue_conversation=True`) and the tools of an in-process server (`create_sdk_mcp_server`), stated from its `@tool` functions |
| Google ADK | Agents, their tools, delegation (`sub_agents` and `AgentTool`), `McpToolset` servers and memory: the memory service of a `Runner` (scope `user`; read by agents with `load_memory` or `PreloadMemoryTool`, written where the code calls `add_session_to_memory`) and its session service (scope unknown, because `user:` and `app:` state outlives a session) |
| Pydantic AI | Tools (functions, `@agent.tool`, toolsets and capabilities), tools that run another agent and `MCPToolset` servers, but not memory |
| Microsoft Agent Framework | Agents, tools (functions, `FunctionTool`, hosted tools such as `get_web_search_tool()`), `as_tool()`, the orchestration builders (`SequentialBuilder`, `HandoffBuilder`, `GroupChatBuilder`, `MagenticBuilder`, `WorkflowBuilder` edges) and MCP tools (`MCPStdioTool`, `MCPStreamableHTTPTool`), but not sessions |
| smolagents | Agents, tools (`@tool`, library tools, `add_base_tools`), `managed_agents`, `MCPClient` and `ToolCollection.from_mcp` servers, but not memory. A `CodeAgent` is a tool that runs code, unconfined when it authorizes every import |
| LlamaIndex | Agents, tools, `AgentWorkflow` handoffs, `McpToolSpec` servers and the indexes that `QueryEngineTool` and `RetrieverTool` retrieve from (knowledge sources whose documents are not read), but not memory |
| Semantic Kernel | Agents, plugins (classes, `KernelPlugin`, the plugins of the library, `plugins=` and the `Kernel`), MCP plugins (`MCPStdioPlugin`, `MCPSsePlugin`, `MCPStreamableHttpPlugin`), `SessionsPythonTool` and the orchestrations (sequential and handoff), but not memory |

A file that imports another agent framework, such as AutoGen, or builds a
LangGraph graph by hand (`StateGraph`), is not read and gives the gap `frameworks` that names it, so
such a project does not scan with no gap. It states the
transport of a server and whether its version is pinned. It cannot read who runs a server or what
a tool does, so those stay `unknown` with a gap that a `--manifest` can close.
The specification is [mcp-framework-collector.md](../specs/mcp-framework-collector.md).

A server's tools are known only from a list that someone saved. `--mcp-tools DIR` reads
`DIR/<server name>.json`, the result of one `tools/list` call, either as the JSON-RPC response or as
the bare result. Nothing is started. Only each tool's name and its `readOnlyHint` and
`destructiveHint` are kept, and they set the tool's effect: `readOnlyHint` true is `read`,
`destructiveHint` false is `write`, any other annotations are `irreversible`, and none leave it
unknown. Descriptions, titles, schemas, icons and `_meta` are dropped. A list of a remote server
keeps a gap, because `tools/list` can differ for each caller. A file that cannot be read, is
only the first page of a list, or matches no server becomes a gap.

```console
$ uv run wardscape collect project examples/support-agents --mcp-tools examples/support-agents/mcp-tools -o snapshot.json
```

To save a list from a local server, name the server and give its command after `--`:

```console
$ mkdir -p mcp-tools
$ uv run wardscape mcp-tools --name tickets -o mcp-tools -- uvx some-mcp-server
```

This is the one command that starts a program: the server you typed, with your environment and
rights. It sends only `server/discover` or `initialize` and `tools/list`, never `tools/call`, and
stops the server afterwards, also when it ends by Ctrl-C, SIGTERM or SIGHUP. `-o` takes an
existing folder, which gets `tickets.json` (the file name that `--mcp-tools` looks for), or a file
path; a path that is not an existing folder is taken as a file name. It needs Linux or macOS.
`collect` and `scan` never start anything. Remote servers are not
reached; save their list with a client that handles their sign-in.

The specification is [mcp-server-tools.md](../specs/mcp-server-tools.md) and the decision is
[ADR 0014](../adr/0014-listing-tools-by-starting-a-server.md).
