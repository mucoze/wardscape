# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and the package follows [Semantic Versioning](https://semver.org/). What a version change promises
for each interface is in [docs/versioning.md](docs/versioning.md).

## 0.4.0 - beta

The beta, which completes [phase 3](docs/roadmap.md#3-continuous-posture) of the roadmap. The
snapshot `schema_version` `0.8` and report `report_version` `0.5` are unchanged, and the command
line gains only `--sarif-category`. The word beta is a label and not part of the version number.

### Added

- `collect vertex` reads the VPC Service Controls perimeters of the organization and the audit
  configuration of the folders and the organization above the project, with `GET` requests, once per
  run and also when the project has no deployed model. A model on a public endpoint gets
  `network_exposure` `restricted` or `public`, and `request_logging` combines the project and its
  ancestors as Google does, where 0.3.0 left them unknown. Dry-run perimeters, bridges, ingress
  policies, dedicated public endpoints, other access-level conditions, exempted callers, and any
  call that was denied or not understood stay unknown with a gap. The collector needs four more read
  permissions at the organization (see the guide) and `schema_version` stays `0.8`. It is tested on
  responses written from Google's discovery documents, and the organization reads were also tested
  on a Google Cloud organization.

### Changed

- `wardscape scan --format sarif` takes `--sarif-category`, which writes the run's
  `automationDetails.id`. The Action passes `wardscape/<file name>` when it scans two or more files,
  so `upload-sarif` accepts the whole folder. One file gets no category; output without the option
  is unchanged.
- A `collect vertex` gap for a refused call now names the reason that Google gives with it. A call
  to an API that is turned off in the project, such as Agent Registry or Model Armor, reads
  `403 PERMISSION_DENIED (SERVICE_DISABLED)`, where it read `403 PERMISSION_DENIED`, the same as a
  missing permission. The field stays unknown.

## 0.3.0 - alpha

Still an alpha. The command line gains the options `--history`, `--format ocsf`, `--rules` and
`--policy` for `scan`, `--rules` and `--policy` for `diff`, repeated `--profile` for `collect bedrock`, and the Action inputs
`history-dir`, `aws-profiles` and `aws-regions`. `schema_version` `0.8` and `report_version` `0.5`
are unchanged. Without the new options, text and SARIF output, fingerprints, statuses and exit codes
match 0.2.1, and the JSON report only gains keys whose value is empty, zero, false or null. Phase 3
stays open until the beta.

### Added

- The GitHub Action reads AWS accounts with the new inputs `aws-profiles` and `aws-regions`
  (`paths` is optional when `aws-regions` is set), installs boto3 from a hash-pinned
  `action/aws-requirements.txt` only for that input, and with `history-dir` writes the six history
  counts and the compared run's date to the step summary. `examples/scheduled-scan/` holds a
  weekly scan workflow and the script that creates its read-only AWS roles.
  Existing workflows are unchanged.
- The container lab attacks the example application with PyRIT: 20 variants of each of the two
  injections, 12 rule-based and 8 written by the local model, against the application with and
  without controls, scored only by what the application did. `lab.py --variants` adds the trials
  against the unprotected application to the evidence. The example changes; the command line and
  formats do not.
- The fleet finance lab runs as containers (`examples/fleet-finance/compose.yaml`) on an internal
  network with no published port, for Podman or Docker; `lab.py --from-results` turns the runner's
  `trials.jsonl` into evidence. The example changes; the command line and formats do not.
- `--policy FILE` for `scan` and `diff` reads an organization policy that can only make a run
  stricter: `fail_on` and `fail_on_unknown` (the stricter of file and flag wins), `severity_floor`
  (raises a failure's severity, never lowers it, and records `policy.raised_from`), `never_accept`
  and `max_acceptance_days` (acceptances it refuses are listed in `refused_acceptances` and their
  failures count again) and `rules` (custom rule files next to the policy). The report gains
  `policy_read` and `refused_acceptances`, and findings gain `policy`, so `report_version` stays
  `0.5`. `wardscape schema policy` prints the schema.
- `--rules FILE` for `scan` and `diff` (repeatable) loads custom rules written as YAML data: a node
  kind, an optional filter and a condition tree over snapshot attributes. A rule file runs no code;
  an attribute that is not set gives `unknown`, never a pass. Findings carry `rule_source: custom`
  and the report gains `custom_rules_read`, so `report_version` stays `0.5`. `wardscape schema rules`
  prints the schema. See [the guide](docs/guide/custom-rules.md) and
  [the specification](docs/specs/policy-and-custom-rules.md).
- `wardscape collect bedrock --profile` may repeat to read several AWS accounts into one snapshot.
  Ids carry the profile name after their kind (`agent/prod/eu-central-1/ID`) and an account that
  cannot be read becomes the gap `account.<profile>`. One profile or none is unchanged.
- `wardscape scan --format ocsf` prints one OCSF 1.10.0 Detection Finding event per line for a SIEM:
  a Create event for each failure and each unknown result, a Suppressed status for an accepted
  risk, and, with `--history`, Close events for failures that were resolved or are no longer
  present. It adds no key to the report, so `report_version` stays `0.5`.
  See [the specification](docs/specs/ocsf-output.md).
- `wardscape scan --history FILE` records each run in a small JSON file and labels every failure
  `new`, `returning` or `unchanged` against the previous run. It lists the failures that stopped as
  `resolved`, `no_longer_present` or `now_unknown`, as `wardscape diff` does. The labels appear in
  the text, JSON, SARIF (`baselineState`) and HTML output, in the new `history` keys of the report.
  History never changes a status, a severity, a fingerprint or the exit code. A missing file starts
  a history; scanning the same snapshot again with the same version repeats the labels and leaves
  the file unchanged; the file keeps at most 1,000 runs and only ids, severities, dates and counts.
  `wardscape schema history` prints its schema, `schemas/history.schema.json`. A file that is
  malformed or from a newer release gives exit code 2 and nothing is written.
- The Action input `history-dir` keeps one history file per scanned file. See
  [the CI guide](docs/guide/ci.md#report-what-changed-since-the-last-run) and
  [the specification](docs/specs/finding-history.md).

## 0.2.1 - alpha

Still an alpha. The command line, `schema_version` `0.8` and `report_version` `0.5` are unchanged, and
the output and fingerprints for projects that no framework file in them touches are unchanged. The
files of the five frameworks below now give agents and findings, so `--fail-on` and
`--fail-on-unknown` can fail where 0.2.0 passed. This release closes phase 2 of the
[roadmap](docs/roadmap.md).

### Added

- `wardscape collect project` reads Pydantic AI. Each `Agent(...)`, with or without type arguments such as `Agent[Deps, str]`, is an
  agent named by `name` or its variable. Functions in `tools`, `Tool(function)`, `@agent.tool`,
  `@agent.tool_plain` and the tools of a `FunctionToolset` are tools of origin `application`; the
  tools of the library (`duckduckgo_search_tool`, `tavily_search_tool`, the `WebSearch` capability and
  native tools such as `WebSearchTool`) are `platform`; imported names are unknown. A tool that runs
  another agent (`run`, `run_sync`, `run_stream`) is delegation. `MCPToolset` gives a server:
  `remote` for a URL or an HTTP transport, `local_process` for a script or a stdio transport with
  `version_pinned` from the launcher, and `in_process` for a `FastMCP` server; the `MCP` capability
  gives a remote server. A toolset wrapper (`.prefixed()`, `.filtered()`), a capability that can
  change tools, `load_mcp_toolsets` and a list that is not written out keep the gap `tools`; an agent
  built `from_spec` or `from_file` gives the gap `frameworks`. Memory is not read, so the memory gaps
  stay. A file of Pydantic AI no longer gives the gap `frameworks`, so `--fail-on-unknown` can now
  fail on its agents. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads Microsoft Agent Framework 1.x. `Agent(...)`, `RawAgent(...)` and
  `client.as_agent(...)` are agents named by `name`, `id` or their variable. Functions in `tools`
  (also one tool outside a list, and `default_options={"tools": [...]}`) and `FunctionTool(func=f)`
  are tools of origin `application`; hosted tools such as `client.get_web_search_tool()` are
  `platform`; imported names are unknown. `agent.as_tool()` is delegation, and so are the edges of
  `SequentialBuilder`, `HandoffBuilder` (`add_handoff`, otherwise a mesh), `GroupChatBuilder` and
  `MagenticBuilder` (the orchestrator or manager agent over the participants) and `WorkflowBuilder`
  (`add_edge`, `add_chain`, `add_fan_out_edges`, `add_fan_in_edges`). `MCPStdioTool` is a
  `local_process` server with `version_pinned` from the launcher; `MCPStreamableHTTPTool` and
  `get_mcp_tool` are `remote`. An MCP tool, a list that is not written out, `context_providers`, a
  run with `tools=` and a participant list that is not written out keep the gaps `tools` or
  `delegates_to`; a file that imports `ChatAgent` of the 0.x releases gives the gap `frameworks`.
  Sessions are not read, so the memory gaps stay. A file of Agent Framework no longer gives the
  gap `frameworks`, so `--fail-on-unknown` can now fail on its agents. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads smolagents 1.x. `CodeAgent(...)` and `ToolCallingAgent(...)` are
  agents named by `name` or their variable. Functions with `@tool` and classes of the project are
  tools of origin `application`; the tools of the library such as `DuckDuckGoSearchTool()` and
  `add_base_tools=True` are tools of unknown origin; `Tool.from_space(..., name=)` is `third_party`.
  `managed_agents` is delegation. A `CodeAgent` runs code that its model writes, so it has a tool
  with the effect `code_execution`; with the local interpreter and
  `additional_authorized_imports=["*"]` its file and network access are `full` and `open`, and
  otherwise they stay unknown, so `unconfined_code_execution` can now judge it. `MCPClient` and
  `ToolCollection.from_mcp` are servers (`StdioServerParameters` is `local_process` with
  `version_pinned` from the launcher, a dict with `url` is `remote`). Agent memory is not read, so the
  memory gaps stay. A file of smolagents no longer gives the gap `frameworks`, so
  `--fail-on-unknown` can now fail on its agents. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads LlamaIndex 0.14. `FunctionAgent`, `ReActAgent`, `CodeActAgent` and
  `AgentWorkflow.from_tools_or_functions` are agents; functions of the project, `FunctionTool` and
  the tool specs of other packages are tools. `AgentWorkflow(agents=[...])` is delegation by
  `can_handoff_to`, and a function tool that runs another agent is delegation too. A `CodeActAgent`
  has a tool with the effect `code_execution` whose access stays unknown. `McpToolSpec` over a
  `BasicMCPClient` and `get_tools_from_mcp_url` are servers. A `QueryEngineTool` or `RetrieverTool`
  over an index that the file builds is a `knowledge_source` that its agent `retrieves_from`, with
  the gap `content`; the agent keeps the gap `knowledge` only where it uses an engine that is not
  understood. Memory is not read, so the memory gaps stay. A file of LlamaIndex no longer gives the
  gap `frameworks`, so `--fail-on-unknown` can now fail on its agents. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads Semantic Kernel 1.48. `ChatCompletionAgent` and the agents of
  the services are agents; an object of a plugin class of the file, `KernelPlugin` and the plugins of
  the library are tools, whether in `plugins=` or in the `Kernel` that the agent is given, and
  `SessionsPythonTool` has the effect `code_execution` whose access stays unknown. `MCPStdioPlugin`,
  `MCPSsePlugin`, `MCPStreamableHttpPlugin` and `MCPWebsocketPlugin` are servers. Delegation is read
  from `SequentialOrchestration`, `HandoffOrchestration` with `OrchestrationHandoffs` and plugins
  that run another agent; a group chat or Magentic orchestration, whose manager picks the speaker,
  gives its members the gap `delegates_to`. An agent that a service defines keeps the gap `tools`.
  Memory is not read, so the memory gaps stay. A file of Semantic Kernel no longer gives the gap
  `frameworks`, so `--fail-on-unknown` can now fail on its agents. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).

## 0.2.0 - alpha

The first release. It is an alpha: the command line, the snapshot and the report can still change
in a minor release, after a deprecation as described in the versioning policy. The format versions
are snapshot `schema_version` `0.8` and `report_version` `0.5`.

### Added

- A GitHub composite action (`action.yml`) installs wardscape from its own checkout with hash-pinned dependencies and runs `wardscape scan` on the listed files, with the usual scan options and optional SARIF output. See the README. It installs wardscape from the checkout of the tag you name in `uses:`, never from a package index, so there is no `version` input.
- `wardscape mcp-tools --name NAME [--output DIR|FILE] -- COMMAND [ARGS...]` starts the one local MCP server that you type, asks it for its tool list over stdio and writes the file that `collect project --mcp-tools` reads, holding only tool names, `readOnlyHint` and `destructiveHint`. It never sends `tools/call` and stops the server's whole process group when it ends. `collect` and `scan` still start nothing. It needs Linux or macOS and refuses to run elsewhere. See [ADR 0014](docs/adr/0014-listing-tools-by-starting-a-server.md).
- `wardscape collect project` reads LangChain and LangGraph. `create_agent` and `create_react_agent`
  give agents named by `name` or by the variable they are bound to. Their tools are `@tool` and plain
  functions and classes of the file (`application`), dicts of a model provider such as
  `{"type": "web_search_preview"}` (`platform`) and imported classes (unknown origin); a tool list
  that is not written out, such as `ToolNode(...)`, `await client.get_tools()` or a `middleware`
  list, is a `tools` gap. `create_supervisor(agents=[...])` gives a supervisor agent that delegates
  to each listed agent, and `create_handoff_tool(agent_name=...)` in the tools of an agent of a
  `create_swarm` gives delegation to the agent of that name; an agent that a hand-built `StateGraph`
  runs as a node keeps a `delegates_to` gap, and the file gives the gap `frameworks`. A `checkpointer=`
  or `store=` of an agent or of `compile()` is an `agent_memory` that the agents of the graph read and
  write; its scope is unknown with a gap, because the `thread_id` and the namespace of the store are
  chosen when the graph is invoked. A `MultiServerMCPClient({...})` with literal connections gives one
  `mcp_server` per key, with transport and `version_pinned` as for `.mcp.json`. `langgraph` and
  `langchain` leave the list of frameworks that are not read, so a file that only imports them no
  longer gives the gap `frameworks`. A run of an unknown agent now keeps the memory gaps only of the
  agents of its own framework. See [the specification](docs/specs/agent-framework-readers.md). The
  example `examples/support-agents/refund_desk.py` has passing, failing and unknown cases.
- `wardscape collect project` reads the Claude Agent SDK. Each `ClaudeAgentOptions(...)` is an agent
  named by its binding. Names in `tools` and `allowed_tools` are platform tools (`Read`, `Bash`,
  `WebFetch` and the others) and a preset or no literal `tools` list keeps the gap `tools`;
  `mcp__<server>__<tool>` names a tool of that server. A literal `mcp_servers` dict is read like
  `.mcp.json`, and `create_sdk_mcp_server(name=..., tools=[...])` is an in-process server of origin
  `application` that provides its `@tool` functions, so it has no `provides` gap. Subagents in
  `agents={...}` are delegates with their own tools. `resume=`, `session_id=` and
  `continue_conversation=True` give the agent a stored conversation as `agent_memory`, shared for a
  literal id or `continue_conversation`, otherwise unknown with a gap. A file that imports
  `claude_agent_sdk` no longer gives the gap `frameworks`. Only names are kept. See [the
  specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads Google ADK. `Agent`, `LlmAgent`, `SequentialAgent`,
  `ParallelAgent` and `LoopAgent` are agents; functions, `FunctionTool(func=f)` and classes of the
  project are tools of origin `application`, tools of the library such as `google_search`,
  `VertexAiSearchTool`, `load_memory` and `PreloadMemoryTool` are `platform`, and imported classes
  are unknown; `sub_agents` and `AgentTool(agent=x)` are delegation; `McpToolset` gives a server,
  `local_process` with `version_pinned` from the launcher for stdio parameters and `remote` for
  streamable HTTP or SSE. A memory service of a `Runner` is `agent_memory` of scope `user`, read by
  agents with `load_memory` or `PreloadMemoryTool` and written by the runner's agents where the code
  calls `add_session_to_memory`, else they keep the gap `writes_memory`; a session service is
  `agent_memory` with a scope gap, because `user:` and `app:` state outlives a session. A file of
  Google ADK no longer gives the gap `frameworks`, so `--fail-on-unknown` can now fail on agents
  whose memory is not read. Only names are kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` reads the sessions of the OpenAI Agents SDK as agent memory. Each
  session (`SQLiteSession`, `SQLAlchemySession`, `RedisSession`, `EncryptedSession` and the others)
  is an `agent_memory`; `Runner.run`, `run_sync`, `run_streamed` and `as_tool` with `session=` make
  the starting agent and every agent it hands off to read and write it. Its scope is `shared` for a
  literal session id on a stored backend or an in-memory database made at module level, `session`
  for an in-memory database made inside a function (also `shared` for a literal id when the backend is
  unknown but the session is made at module level), and otherwise unknown with a gap; the retention
  is limited for a literal `ttl` and for `EncryptedSession`. An agent keeps its memory gaps when a
  run of it sets a session, `conversation_id` or `previous_response_id` that is not understood. No
  session id, path, URL or key is kept. A name imported from another file of the run is resolved by
  its dotted path under the given directory. A run whose starting agent is not read, such as a generic helper, and that sets a session or a
  chain keeps the memory gaps of every agent. A name that a file assigns more than once, takes as a
  parameter or also imports is not followed, so a `tools`, `handoffs` or crew `agents` list or a
  server `params` held in such a name is now a gap, and `--fail-on-unknown` can fail where it passed.
- `wardscape collect project` reads Strands Agents. `Agent(...)` is an agent named by `name`,
  `agent_id` or its variable. `@tool` functions are application tools, names imported from
  `strands_tools` or another package are tools of unknown origin, and strings and
  `load_tools_from_directory` are a `tools` gap. An agent or `x.as_tool()` in `tools` is delegation, a
  `Swarm` lets every member delegate to every other, and a `GraphBuilder` with literal `add_node` and
  `add_edge` calls gives one edge per edge; anything else is a `delegates_to` gap.
  `session_manager=` (`FileSessionManager`, `S3SessionManager`, `RepositorySessionManager`,
  `AgentCoreMemorySessionManager`) is agent memory with the scope rule of the Agents SDK sessions, and
  `memory_manager=` is agent memory with a scope gap. `MCPClient` is an MCP server, local with the
  version pin read from its launcher or remote; an agent with one keeps its `tools` gap. Strands
  files no longer give the `frameworks` gap. No prompt, id, URL, command or path is kept. See
  [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project` gives the gap `app/<name>.frameworks`, naming the framework and the
  file, for a Python file that imports Pydantic AI,
  LlamaIndex, Microsoft Agent Framework, smolagents, AutoGen or Semantic Kernel,
  which are not read yet. A project of those frameworks no longer scans with no gap, so
  `--fail-on-unknown` can now fail on it. See [the specification](docs/specs/agent-framework-readers.md).
- `wardscape collect project --mcp-tools DIR` reads the tools of MCP servers from saved `tools/list` answers (`DIR/<server name>.json`) without starting anything. It keeps each tool's name and its `readOnlyHint` and `destructiveHint`, which set the tool's effect, and drops descriptions, schemas and the rest. A server with a list gets `tool` nodes and a `tool_effects` gap in place of its `provides` gap; a remote server keeps a `provides` gap, because its list can depend on the caller. An OpenAI Agents SDK agent can invoke the tools of its `mcp_servers`, and its `tools` gap closes when each server has a list and none passes `tool_filter`. With the lists in `examples/support-agents`, `mcp_server_not_pinned` judges its servers. See [the specification](docs/specs/mcp-server-tools.md).
- `wardscape collect azure` reads Azure AI Foundry accounts, projects, agents and model deployments from a resource group with read-only calls. Needs `wardscape[azure]`. The tools, MCP servers, search indexes, web search and memory stores of a prompt agent become tools, servers, knowledge sources, an untrusted input and agent memory; content filter policies decide whether a deployment blocks prompt attacks; the role assignments of agent identities give their access to deployments. Tested with responses written from Microsoft's reference, and read-only against one Foundry account on Dec 25, 2026, which led to two fixes. See [the specification](docs/specs/azure-foundry-collector.md).
- `wardscape collect azure` also reads the network settings, Azure Monitor diagnostic settings and
  Defender for AI settings of each Foundry account. They set three new attributes of its model
  deployments: `network_exposure` (`public`, `restricted` or `private`), `request_logging` and
  `threat_protection`. `Reader` on the resource group is still enough.
  Network addresses, subnets and log destinations are never kept.
- `wardscape collect bedrock`, `collect vertex` and `collect cloudformation` set the three
  attributes where the platform shows them. Bedrock takes `request_logging` from model invocation
  logging and `threat_protection` from GuardDuty AI Protection, which needs `guardduty:ListDetectors`
  and `guardduty:GetDetector`; a template takes `threat_protection` from its GuardDuty detector;
  Vertex AI marks models on Private Service Connect and peered endpoints `private` and takes
  `request_logging` from the project's Data Access audit logs. Everything else stays `unknown`
  with a gap. See [the specification](docs/specs/deployment-settings-collectors.md).
- `wardscape collect vertex` reads Google Vertex AI reasoning engines, endpoints and models of one project in one or more locations with read-only calls. Needs `wardscape[gcp]`. Tested with responses written from Google's public discovery document, and read-only against one live Google Cloud project on Dec 24, 2026, with no permission errors. Network exposure and request logging of model deployments have not run live. See [the specification](docs/specs/vertex-collector.md).
- `wardscape collect vertex` also reads the Model Armor floor setting, the MCP servers and tools of Agent Registry, the project's allow policy with the permissions of its roles, and models that no endpoint serves. A floor setting that does not block prompt attacks marks deployed models as unfiltered, and project grants give identities a read, write or admin level on model deployments. The identity needs a custom role with seven read permissions, listed in the README.
- `wardscape collect vertex` reads a standalone Memory Bank, a reasoning engine with a memory bank and no `spec`, as agent memory with no agent. A location's `memoryBanks` gap says that no call lists the banks that the engine list leaves out.
- `wardscape bom` writes a CycloneDX 1.6 AI bill of materials of a manifest or snapshot: agents, models, tools, knowledge sources, data stores and agent memory as components, MCP servers as services, and their relationships as dependencies. See [the specification](docs/specs/cyclonedx-bom.md).
- `wardscape collect project` reads MCP configuration files and the source of the agent frameworks
  that the entries above name, and of CrewAI agents, into a snapshot, without running anything.
  A manifest states `delegates_to`,
  `reads_memory`, `writes_memory` and `provides` to close the gaps it reports.

- Four rules: `mcp_server_not_pinned`, `delegation_without_caller_identity`,
  `memory_poisoned_by_untrusted_input` and `memory_without_tenant_isolation`. They are mapped to
  the OWASP agentic risks ASI01, ASI03, ASI04, ASI06 and ASI07, the OWASP LLM list and the NIST AI
  RMF. See [the specification](docs/specs/delegation-memory-rules.md).
- Every report format says how many agents the two memory rules could not judge because a
  `reads_memory` or `writes_memory` gap hides their memory, and JSON lists them in
  `memory_unjudged_agents`, as it does for the path rules. The note changes no status, severity,
  fingerprint or exit code.
- Three rules for model deployments: `model_without_network_restriction` (medium) fails a
  deployment that accepts requests from any address, `model_without_request_logging` (low) one
  whose requests are not logged, and `model_without_threat_protection` (low) one that no threat
  detection service watches. They judge every deployment and give `unknown` where the attribute
  is not stated, so a manifest that leaves them out now gives an incomplete report and
  `--fail-on-unknown` exits with 1 until it states them. They are mapped to the OWASP lists, MITRE ATLAS and the NIST AI RMF. See
  [the specification](docs/specs/deployment-exposure-rules.md).

- Thirteen rules that find attack paths from untrusted input to business systems and weak settings
  of agents, tools, knowledge sources and identities, with text, JSON, SARIF and HTML output, a
  ranked list of fixes and `diff` to compare two versions in CI.
- Input from a `wardscape.yaml` manifest, from Amazon Bedrock resources in CloudFormation
  templates, and from an AWS account with read-only calls (`wardscape collect bedrock`).
- The account collector reads Bedrock agents, knowledge bases (including the connectors of managed
  knowledge bases), data sources and guardrails; Amazon Bedrock AgentCore runtimes, gateways and
  targets, and the tool lists of AgentCore harnesses, which link a harness-backed runtime to its
  gateway tools; the identity policies of agent, function, AgentCore runtime and gateway roles,
  which set `has_role_on` access to knowledge bases, buckets, models and the Lambda functions of
  tools; the resource policies of those functions, whose grants to a role add to its access; model
  invocation logging and CloudTrail selectors, which set `audit_logging`; the data events of
  gateways, which set `call_logging` of their tools and, through a manifest link, `audit_logging` of
  runtimes; and several regions in one run (`--region` repeated). Anything it cannot read or judge
  becomes a gap and `unknown`, never a pass.
- Gateway inbound authorizers set `caller_authentication` of their tools when `collect bedrock`
  reads an AWS account: `CUSTOM_JWT` and `AWS_IAM` mean every call is authenticated, `NONE` means
  none is, and `AUTHENTICATE_ONLY` or an unknown type stays `unknown`. A manifest can state the
  value too.
- An agent whose runtime chooses its tools in code that is not read is judged for tools as it is for
  models and knowledge: read access to one is `unknown`, and write or admin access is still excess.
- The `aws` extra needs boto3 1.42.94 or later, for the AgentCore harness calls.
- A rule for tools that write or send and take calls from unauthenticated callers, such as an
  AgentCore gateway with authorizer `NONE`, which no path rule can see because no agent takes part.
- Accepted risks: `--accept` takes a file with an owner, a reason and an expiry date for each
  entry. An accepted failure stays in every format with its status and severity.
- Mappings of every rule to the OWASP Top 10 for Agentic Applications (2026), MITRE ATLAS and the
  NIST AI RMF, listed in [docs/coverage.md](docs/coverage.md).
- JSON Schemas for the snapshot, the report and the diff, published in `schemas/` and printed by
  `wardscape schema`. CI validates example output against them. Finding fingerprints are
  specified and pinned.
- Two example applications on which every rule is tried: a fictional fleet-finance assistant with
  a lab that attacks it with a local model, and an IT service desk. Prowler results appear next to
  findings.
- Versioning and deprecation policy, code of conduct, governance, issue forms, a threat model and
  architecture decision records.
- A release workflow that checks and builds the package and publishes nothing.

### Changed

- The two path rules follow `delegates_to` relationships, unless the delegation has
  `approval: human`, so untrusted input that reaches one agent can now reach the tools of the
  agents it delegates to. An agent whose delegation is a collection gap is counted as not judged by
  the path rules.
- The Bedrock collectors report a supervisor agent's collaborators, and those of an AgentCore
  runtime, as the gap `delegates_to` instead of `collaborators`. Such an agent is now counted as not
  judged by the path rules, and a manifest that lists its `delegates_to` closes the gap.
- The Bedrock collectors read an agent's memory configuration. Session summaries become agent
  memory that the agent reads and writes, with a gap on its scope, so the memory rules judge it; a
  configuration set at deployment or a memory type that is not mapped gives the gaps
  `reads_memory` and `writes_memory`. Every AgentCore runtime has these two gaps too, because its
  code chooses its memory. Before, such agents read as agents without memory.

- Snapshot `schema_version` `0.8` has `mcp_server` and `agent_memory` nodes, the
  relationships `provides`, `delegates_to`, `reads_memory` and `writes_memory`, the edge
  attribute `acts_with_caller_identity`, and the `model_deployment` attributes
  `network_exposure`, `request_logging` and `threat_protection`. `approval` is also valid for
  `delegates_to`.
- The manifest accepts `mcp_servers` and `agent_memory` sections and the agent fields
  `delegates_to`, `reads_memory` and `writes_memory`.

### Known limits

- The account collector was run on one sandbox account in one region and matched an AWS CLI count
  of every resource type or gave a gap. It has not been tried on large or varied accounts.
- A runtime is not linked to a gateway unless a manifest says so or a harness configures it; each
  other tool keeps a gap.
- Gateway policy engines, interceptors and targets are not read. A gateway whose authorizer only
  authenticates (`AUTHENTICATE_ONLY`) leaves `caller_authentication` unknown.
- Service control policies, session policies and bucket and key policies are not read. Function
  policies are read from an account and, as `AWS::Lambda::Permission`, from a template.
- Collection covers Amazon Bedrock and Bedrock AgentCore, Google Vertex AI, Azure AI Foundry, MCP
  configuration files and the source of the agent frameworks named above. The Google Cloud and Azure
  collectors were each run on one account and are otherwise tested with recorded responses. The
  framework readers parse code without running it, so a tool list or a setting that the code
  computes becomes a gap.
- The GitHub Action has been run only through its tests, not yet on a GitHub runner.

### Deprecations and removals

None. This is the first release.
