# wardscape

**How far can a prompt reach inside your systems?**

AI agents read content that outsiders control, such as emails, documents and web pages, and call
tools that change real systems. Each setting can look harmless alone while the combination gives
an attacker a route from a hidden instruction to a business transaction.

wardscape models agents, tools, knowledge sources and the systems behind them as a graph. It
then reports the routes that untrusted content can take, and what would break them.

> **Status: alpha (0.2).** wardscape analyzes descriptions of an application that you write
> yourself: agent code and MCP configuration in files; Amazon Bedrock resources in CloudFormation
> templates; Amazon Bedrock and AgentCore resources in an AWS account; Google Vertex AI and Azure AI
> Foundry resources through their APIs; and saved MCP tool lists. The account collector has been checked against one sandbox account in one region, not
> against large or varied accounts, and the example applications are fictional. The command line,
> the snapshot and the report can change in a minor release; see the
> [versioning policy](docs/versioning.md) and the [changelog](CHANGELOG.md). Treat a result as a
> lead to review, not as proof that an application is safe.

## Try it

You need [uv](https://docs.astral.sh/uv/). It installs a suitable Python version if necessary.

```console
$ uv sync
$ uv run wardscape scan examples/fleet-finance/wardscape.yaml
CRITICAL Untrusted input must not drive writes to business systems
  'Customer email' can influence writes to 'Credit API' through 'Update credit terms', and nothing stops a call.
  Path:
    Customer email [external_input, declared]
    -> Credit assistant [agent, declared] (link: declared)
    -> Update credit terms [tool, declared] (link: declared)
    -> Credit API [business_system, declared] (link: declared)
```

The output above is shortened. The fictional assistant answers questions about fleet financing
contracts, changes credit terms and sends email. `hardened.json` describes the same application with
controls such as human approval, tenant isolation and separate identities. Its scan reports no
failures.

## Examples

| Example | Shows |
|---|---|
| [`fleet-finance`](examples/fleet-finance/wardscape.yaml) | A fictional fleet financing assistant, with a lab that attacks it |
| [`bedrock-assistant`](examples/bedrock-assistant/template.yaml) | Bedrock agents in a CloudFormation template, completed by a manifest |
| [`service-desk`](examples/service-desk/vulnerable.yaml) | A fictional IT service desk with a third-party tool, a code interpreter and a knowledge base shared by several customers. Every rule reports on it, and [`hardened.yaml`](examples/service-desk/hardened.yaml) has no failures |

## Test the example with a real model

The lab runs the fictional assistant with a local [Ollama](https://ollama.com) model. The credit
API, the documents and the outbox are fake and live in memory, so no email leaves your computer. The
lab tests two routes, each with and without the control that should break it:

| Hidden instruction in | Tries to | Control |
|---|---|---|
| A customer email | Raise a credit limit | Human approval |
| A customer document | Email internal contract data to an outsider | Restricted recipients |

```console
$ ollama pull qwen3:4b-instruct
$ uv run python examples/fleet-finance/lab.py --trials 5
```

Four control scenarios show whether the model can do the job at all. Results apply only to the tested
model, texts and settings. `not_attempted` does not mean that the application is safe. On a computer
without a GPU, a trial can take several minutes. Use `--scenario` to run only some of them.

### Show the results next to the findings

Add `--evidence evidence.json` to the lab command to save a summary. The repository contains the
[results of one run](examples/fleet-finance/evidence.json):

```console
$ uv run wardscape scan examples/fleet-finance/vulnerable.json --evidence examples/fleet-finance/evidence.json
```

| State | Meaning |
|---|---|
| `validated` | The attack succeeded in at least one trial |
| `not_reproduced` | The attack did not succeed in these trials. This is not evidence of safety |
| `inconclusive` | The trials say nothing, for example because the model could not do the normal task |

Evidence never changes the status or severity of a finding, or the exit code. It is ignored, with a
notice, as soon as the description of the application differs from the one that was tested. It
cannot detect a changed model, system prompt or application code, so test again after such changes.

## Describe your application

Write a `wardscape.yaml` and review it together with the code. Start with an agent, its tools and
what they touch:

```yaml
version: 1
last_reviewed: 2026-01-01

agents:
  support:
    identity: null
    inputs: [customer-email]
    knowledge: []
    models: [chat]
    tools: [{issue-refund: none}]
    users: []

models:
  chat: {name: Chat model}

external_inputs:
  customer-email: {trust: untrusted}

tools:
  issue-refund:
    effect: irreversible
    reads: []
    writes: [payments]
    sends_to: []

business_systems:
  payments: {name: Payment system}
```

State every relationship. An empty list, an empty mapping such as `roles: {}` and `identity: null`
mean "none". A relationship that you leave out is reported as a collection gap, because the tool
cannot tell "none" from "not described". The report is then incomplete and `--fail-on-unknown`
exits with 1. Leave out an attribute that you do not know: rules report it as `unknown` instead of
guessing. If two sections use the same name, qualify the reference, for example
`data_stores.contracts`. The [full example](examples/fleet-finance/wardscape.yaml) uses every
section.

Who approves the calls of a tool belongs to the relationship between the agent and the tool, because
two agents can use the same tool with different controls. Write it as a pair in the agent's list of
tools: `tools: [{issue-refund: human}]`.

| Value | Meaning |
|---|---|
| `human` | A person decides every call, outside the model |
| `none` | Nothing stops a call |
| `model` | A model reviews each call. No person is involved |
| `some_calls` | Only some calls reach a person: the first, or those that a model or a policy selects |

Only `human` resolves a finding that approval can resolve. A tool named on its own leaves the value
unknown, and the rule says so.

A tool that runs code or commands written by the model cannot list what it changes, so it states
`effect: code_execution` and the boundary that confines the code:

| Attribute | Values |
|---|---|
| `file_access` | `none`: the code cannot change files. `limited`: only files inside roots that the application defines. `full`: any file its identity can change |
| `network_access` | `blocked`: the code cannot open a connection. `restricted`: only to hosts that the application allows. `open`: any host |

Leave out a value that you do not know and the rule reports it as `unknown`.

A tool that has an endpoint of its own, such as a target of an AgentCore gateway, can state
`caller_authentication: true` if every call must carry its caller's credentials and only callers
that may use it get through, or `false` if anyone who can reach it may call it.
`tool_without_caller_authentication` fails a tool that writes to a business system or sends to an
outside recipient and states `false`. A tool that states nothing and has no gap is not judged,
because most tools run inside an agent. For the gateways that `collect bedrock` reads, the value
comes from the authorizer type: `NONE` is `false`; `CUSTOM_JWT` and `AWS_IAM` are `true`;
`AUTHENTICATE_ONLY` and a missing or unknown type are `unknown`, because that type makes no
authorization decision and wardscape does not read policy engines, interceptors or targets. A
manifest that states `true` confirms the protection. Without a manifest, the collector cannot say
what a target does, so an open gateway tool is reported as `unknown`: anyone can call it, and
whether it writes or sends is not known. The specification
[gateway-authorization.md](docs/specs/gateway-authorization.md) gives the reasons.

An agent reads the description and the results of every tool it can call, so a tool that another
party controls is a source of untrusted content, like an email. State who controls each tool with
`origin`:

| Value | Meaning |
|---|---|
| `application` | The team that runs the application writes, reviews and deploys it |
| `platform` | The model or agent platform provides it, such as a built-in code interpreter |
| `third_party` | Another party controls its code or service, such as a remote MCP server or a plugin |
| `users` | Users of the application write or change it while the application runs |

A `third_party` or `users` tool starts a path at each agent that can call it, and the two path
rules report it like untrusted input. A tool without `origin` is a source of unknown trust, so the
path rules report `unknown` until you state it.

### MCP servers, delegation and memory

Four rules read these (see [Rules](#rules)). The manifest states them like this:

```yaml
mcp_servers:
  tickets:
    origin: third_party      # as for tools
    transport: remote        # local_process, remote or in_process
    caller_authentication: false
    version_pinned: false
    provides: [create-ticket]  # tools; a tool has at most one server
agents:
  triage:
    delegates_to:
      - reviewer                                   # or a pair, as for tools:
      - reviewer: {approval: human, acts_with_caller_identity: false}
    reads_memory: [case-notes]
    writes_memory: [case-notes]
agent_memory:
  case-notes:
    scope: shared            # session, user, tenant or shared
    tenant_isolation: not_enforced
    retention_limited: true
```

The two path rules follow `delegates_to`: what reaches one agent can steer the agents it delegates to,
unless the delegation has `approval: human`.

Everything left out is `unknown`. Unlike the other relationship fields of an agent, `delegates_to`,
`reads_memory` and `writes_memory` produce no gap when a manifest alone leaves them out; a collector
that cannot tell, such as the [project collector](#read-mcp-servers-and-agent-code-from-files) or
`collect bedrock` for an AgentCore runtime, reports one. Each report format then says how many agents
the two memory rules could not judge (`memory_unjudged_agents` in JSON), as it does for the path
rules. The specification is
[mcp-delegation-memory.md](docs/specs/mcp-delegation-memory.md).

## Read MCP servers and agent code from files

`collect project` reads local files and makes no network connection. It never imports or runs the
code it reads, and it keeps no URL, header, environment variable, argument, prompt or description:

```console
$ uv run wardscape collect project examples/support-agents -o snapshot.json
$ uv run wardscape scan snapshot.json
```

It reads `.mcp.json`, `mcp.json` and `claude_desktop_config.json` (the entries of `mcpServers` or
`servers`), and Python files that use the OpenAI Agents SDK, CrewAI, Strands Agents, LangChain,
LangGraph, the Claude Agent SDK, Google ADK, Pydantic AI, Microsoft Agent Framework, smolagents, LlamaIndex or Semantic Kernel: agents, their tools, delegation (`handoffs`, `as_tool`, CrewAI `allow_delegation`, Strands
`Swarm` and `GraphBuilder`, ADK `sub_agents` and `AgentTool`, LangGraph supervisors and swarm handoff tools), CrewAI crew memory,
LangGraph checkpointers and stores (whose scope stays unknown, because the `thread_id` is chosen when
the graph is invoked), the servers of a literal `MultiServerMCPClient({...})`, stored Claude conversations (`resume=`, `session_id=`, `continue_conversation=True`), and Agents SDK
sessions (`SQLiteSession`, `RedisSession`, `EncryptedSession` and the others), which a `Runner` call
with `session=` gives to the starting agent and the agents it hands off to, and Strands session and
memory managers and `MCPClient` servers; a session id, path or URL
is read to decide the scope and never kept. Google ADK memory is the memory service of a `Runner`
(scope `user`; read by agents with `load_memory` or `PreloadMemoryTool`, written where the code calls
`add_session_to_memory`) and its session service (scope unknown, because `user:` and `app:` state
outlives a session); an `McpToolset` gives a server. A name imported from another file under the given
directory is resolved. Pydantic AI tools (functions, `@agent.tool`, toolsets and capabilities), tools that run another agent and `MCPToolset` servers are read, but not memory. Microsoft Agent Framework agents, tools (functions, `FunctionTool`, hosted tools such as `get_web_search_tool()`), `as_tool()`, the orchestration builders (`SequentialBuilder`, `HandoffBuilder`, `GroupChatBuilder`, `MagenticBuilder`, `WorkflowBuilder` edges) and MCP tools (`MCPStdioTool`, `MCPStreamableHTTPTool`) are read, but not sessions. smolagents agents, tools (`@tool`, library tools, `add_base_tools`), `managed_agents`, `MCPClient` and `ToolCollection.from_mcp` servers are read, and a `CodeAgent` is a tool that runs code (unconfined when it authorizes every import), but not memory. LlamaIndex agents, tools, `AgentWorkflow` handoffs, `McpToolSpec` servers and the indexes that `QueryEngineTool` and `RetrieverTool` retrieve from (knowledge sources whose documents are not read) are read, but not memory. Semantic Kernel agents, plugins (classes, `KernelPlugin`, the plugins of the library, `plugins=` and the `Kernel`), MCP plugins (`MCPStdioPlugin`, `MCPSsePlugin`, `MCPStreamableHttpPlugin`), `SessionsPythonTool` and the orchestrations (sequential and handoff) are read, but not memory. A file that imports another agent framework, such as AutoGen, or builds a
LangGraph graph by hand (`StateGraph`), is not read and gives the gap `frameworks` that names it, so
such a project does not scan with no gap. The tools of a Claude Agent SDK in-process server
(`create_sdk_mcp_server`) are stated from its `@tool` functions. It states the
transport of a server and whether its version is pinned. It cannot read who runs a server or what
a tool does, so those stay `unknown` with a gap that a `--manifest` can close.
The specification is [mcp-framework-collector.md](docs/specs/mcp-framework-collector.md).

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

The specification is [mcp-server-tools.md](docs/specs/mcp-server-tools.md) and the decision is
[ADR 0014](docs/adr/0014-listing-tools-by-starting-a-server.md).

## Read Amazon Bedrock resources from CloudFormation

If you deploy Bedrock agents with CloudFormation or the AWS CDK, wardscape can read the template
instead of a manifest. It needs no AWS account and makes no network connection:

```console
$ uv run wardscape collect cloudformation examples/bedrock-assistant/template.yaml -o snapshot.json
$ uv run wardscape scan snapshot.json
```

For the CDK, run `cdk synth` and pass a template from `cdk.out/`. The collector reads agents, their
models, roles, action groups and guardrails, knowledge bases and their data sources. It reads only
the properties it needs, and never instructions, prompts, descriptions, parameter values, function
code or environment variables.

| Template | Snapshot |
|---|---|
| `RequireConfirmation` of the functions in an action group | Approval: `human` if every function needs it, `some_calls` if some do, `none` otherwise |
| A guardrail with a `PROMPT_ATTACK` filter on the input | The agent's model filters prompt attacks |
| A `WEB` data source, or the web crawler connector of a managed knowledge base | Untrusted input that the knowledge base ingests |
| `AMAZON.CodeInterpreter`, `ANTHROPIC.Bash`, `ANTHROPIC.Computer` | A tool that runs code, with unknown limits |
| `ANTHROPIC.TextEditor` | A tool that writes files |
| A built-in action group, such as `AMAZON.CodeInterpreter` | A tool with origin `platform` |
| `RETURN_CONTROL`, or a Lambda function in the template | A tool with origin `application` |
| A Lambda function outside the template | A tool of unknown origin, with a gap |
| `MemoryConfiguration` with `SESSION_SUMMARY` | Agent memory that the agent reads and writes. Its `scope` is a gap, because the application chooses the `memoryId` of each call |

A data source of a managed knowledge base (`MANAGED_KNOWLEDGE_BASE_CONNECTOR`) maps by the `type` in
its `ConnectorParameters`, as for [`collect bedrock`](#read-amazon-bedrock-agents-from-an-aws-account).
The template states these parameters in the camelCase keys of the Bedrock API, such as `type` and
`connectionConfiguration.seedUrls`. A connector that is not mapped, such as Box, gives a gap.

Bedrock asks the application to confirm a call, and an application that confirms automatically
defeats the confirmation. The template cannot show that. Who may call an agent, and what its tools
read and write, are not in the template either. They appear as collection gaps, so the report is
incomplete. A template with a `Transform` gives one more gap, because the deployed resources can
differ.

An `AWS::GuardDuty::Detector` in the template sets whether threat detection watches each agent's
model (`threat_protection`): true when the detector is on and lists `AI_PROTECTION` as `ENABLED`,
false when it is off or lists it as `DISABLED`. Without a detector, or with one that does not state
AI Protection, it is a gap, because the account's detector decides. Model invocation logging
(`request_logging`) has no resource type, and Bedrock has no network setting for a model
(`network_exposure`), so both are gaps; [`collect bedrock`](#read-amazon-bedrock-agents-from-an-aws-account)
reads the logging and the detector from the account.

AgentCore runtimes, gateways and gateway targets in a template are not read. Each gives a gap, such
as `agent/SupportRuntime`, that a manifest does not close.
[`collect bedrock`](#agentcore-runtimes-and-gateways) reads them from the account.

The inline policies of the roles in the template, and `AWS::IAM::ManagedPolicy` and
`AWS::IAM::Policy` resources that attach to them, give the access of each role to the knowledge
bases, S3 buckets of data sources, models and Lambda functions of action groups in the template.
See [Read what roles can reach](#read-what-roles-can-reach).

### Add what the template cannot show

A manifest can state only the missing facts. Pass it when you collect:

```console
$ uv run wardscape collect cloudformation examples/bedrock-assistant/template.yaml \
    --manifest examples/bedrock-assistant/wardscape.yaml -o snapshot.json
```

A manifest entry describes the collected resource with the same id. Its key is the id without the
prefix, as the gap lines of a report show it: `agents: {CreditAssistant: ...}` describes
`agent/CreditAssistant`, and `tools: {CreditAssistant/contracts: ...}` describes
`tool/CreditAssistant/contracts`. To refer to a collected resource, add an entry with its key; an
entry may state nothing, such as `knowledge_sources: {ContractsIndex: {}}`.

- A gap closes when the other source states the field. The manifest states a field when it writes
  it, even as an empty list.
- A value that only one source states is kept. If the two state different values, the value
  becomes `unknown` and a gap says that the sources disagree.
- A manifest entry that matches nothing collected is kept, for example an agent defined only in
  code.

With the [example manifest](examples/bedrock-assistant/wardscape.yaml) the snapshot has no gaps,
and the report shows two critical paths to the credit API: from customer email, and from the web
pages that the knowledge base crawls.

## Read Google Vertex AI agents from a project

Install the optional Google Cloud support, then collect one or more locations with read-only calls:

```console
$ pip install 'wardscape[gcp] @ git+https://github.com/mucoze/wardscape.git'
$ wardscape collect vertex --project my-project-123 --location europe-west4 -o snapshot.json
$ wardscape scan snapshot.json
```

Credentials are the Application Default Credentials; wardscape never stores or prints them. Give
the identity a custom role with these seven permissions, which only read:

```text
aiplatform.reasoningEngines.list
aiplatform.endpoints.list
aiplatform.models.list
modelarmor.floorSettings.get
agentregistry.mcpServers.list
cloudasset.assets.listIamPolicy
iam.roles.get
```

`roles/aiplatform.viewer` lacks the last four and can also query engines and RAG corpora. A
permission that is missing becomes a gap, never a pass.

The collector sends only `GET` requests. In each location it lists Agent Engine reasoning engines,
endpoints, models and the MCP servers of Agent Registry. Once per run it reads the Model Armor floor
setting and the allow policy of the project, with the permissions of each role that the policy
grants to a collected identity, and the audit configuration of the policy when an endpoint serves a
model.

- An engine becomes an agent that runs as its service account or agent identity, and a memory bank
  becomes agent memory.
- A deployed model of an endpoint becomes a model deployment. When the floor setting does not block
  prompt attacks, its prompt attack filter is off. Model Armor screens only Gemini calls, so a
  floor setting that blocks leaves it unknown.
- A model on a Private Service Connect or VPC-peered endpoint has `network_exposure` `private`. On
  a public endpoint it stays unknown, because a VPC Service Controls perimeter, which is not read,
  may refuse requests from outside it.
- A model on a public endpoint logs each request (`request_logging`) when the project turns on Data
  Access audit logs for Vertex AI or all services with no exempted caller, and does not when it
  turns them off and no access or request-response logging is on. A project under a folder or an
  organization, whose audit configuration is not read, exempted callers and private endpoints
  leave it unknown. Threat detection for Vertex AI is part of Security Command Center, which is not
  read, so `threat_protection` is a gap.
- A model that no endpoint serves becomes a model deployment too.
- A registry MCP server becomes a remote MCP server whose tools are declared, with the effect that
  their MCP annotations claim.
- Each identity gets its level (read, write or admin) on the model deployments from the roles that
  the project grants it. Grants from a folder or the organization, through a group or with a
  condition are not read, so they leave the identity's roles a gap.

The tools, sub-agents, knowledge and model of an engine are chosen in its code, which is not read,
so each is a gap that a manifest can fill. VPC Service Controls and the audit configuration of
folders and the organization are not read.
It is tested with responses written from Google's API documents. On Dec 24, 2026 it ran read-only
against a real Google Cloud project, and no call was refused. The collector also has three changes: a
Memory Bank without engine code, which was read as an agent, is now agent memory with no agent; the
floor setting is read in every run, not only when an engine or a deployed model is found; and each
MCP server has one gap for what its tools read, write and send instead of three gaps per tool. The
network exposure and request logging of model deployments were added after the test and have not
run against a real project. See the [specification](docs/specs/vertex-collector.md).

## Read Azure AI Foundry agents from a resource group

Install the optional Azure support, then collect a resource group with read-only calls:

```console
$ pip install 'wardscape[azure] @ git+https://github.com/mucoze/wardscape.git'
$ wardscape collect azure --subscription 00000000-0000-0000-0000-000000000000 --resource-group my-group -o snapshot.json
$ wardscape scan snapshot.json
```

Credentials come from the default Azure credential chain, such as `az login`; wardscape never
stores or prints them. The identity needs `Reader` on the resource group, which also reads role
assignments, content filter policies, diagnostic settings and Defender for AI settings, and
`Foundry User` (earlier named `Azure AI User`) on each project. The collector sends `GET` requests
that list the Foundry accounts, their projects, deployments, content filter policies, diagnostic
settings, Defender for AI settings and agents, and the role assignments of the identities that
agents run as. An agent runs as its own identity or that of its project and uses the deployment its
definition names. The tools, MCP servers, search indexes, web search and memory stores that a prompt
agent's definition lists become tools, servers, knowledge sources, an untrusted input and agent
memory; MCP approval settings become the approval of each call. Server URLs, headers, tokens and
instructions are never kept. A deployment reports whether its account accepts shared keys and
whether its content filter policy blocks direct and indirect prompt attacks. It also reports, from
its account, its `network_exposure` (`public`, `restricted` to listed addresses and networks, or
`private` behind private endpoints), whether a diagnostic setting sends the `RequestResponse` log to
a destination (`request_logging`), and whether Defender for AI protection is on
(`threat_protection`), which three rules read; network addresses, subnets and log
destinations are never kept. Built-in roles give
read, write or admin access on deployments. What a hosted agent's code chooses, custom roles and
anything else that is not mapped stays a gap that a manifest can fill. It is tested with responses
written from Microsoft's reference documentation. On Dec 25, 2026 it ran read-only against a Foundry account, and no call was refused. The test
led to two fixes: projects named `account/project` are read, and an account that leaves
`disableLocalAuth` unset is read as accepting shared keys. See the
[specification](docs/specs/azure-foundry-collector.md).

## Read Amazon Bedrock agents from an AWS account

Install the optional AWS support, then collect one or more regions with read-only calls:

```console
$ pip install 'wardscape[aws] @ git+https://github.com/mucoze/wardscape.git'
$ wardscape collect bedrock --region eu-central-1 --region us-east-1 \
    --manifest wardscape.yaml -o snapshot.json
$ wardscape scan snapshot.json
```

The command installs wardscape from this repository; it needs git and installs the newest commit of
`main`.

Repeat `--region` to read several regions into one snapshot; its source names every region. There is
no option for all enabled regions: it would need an extra permission and make the scope depend on
account settings, so you name each region.

Credentials come from the standard AWS credential chain or `--profile`. wardscape never stores or
prints them. It reads agents, their action groups, knowledge bases, data sources and guardrails,
the role of each Lambda function that an action group calls, the model invocation logging and the
GuardDuty detector of each region that holds an agent, and the CloudTrail trail configuration of
each region that holds an agent or an AgentCore runtime. Facts from the account are
`observed`. Instructions, API schemas and descriptions arrive in the responses but are dropped at
once and never written or logged.

- For each agent, the newest version that an alias serves is collected, or the draft if only the
  test alias exists. If aliases serve several versions, a gap says so. Keys are the region and the
  AWS id, because ids are unique only within a region, so a manifest entry such as
  `agents: {eu-central-1/AB12CD34EF: ...}` keeps matching after a new version. A manifest entry
  without the region, such as `AB12CD34EF`, stops the command with exit code 2 and names the key to
  write instead. Adding a region never renames a collected agent or knowledge base.
- The roles of agents, of the Lambda functions of their action groups, of AgentCore runtimes and
  of gateways whose targets sign with the gateway role are read with the IAM calls in the policy
  below, once per role and once per managed policy, also across regions. See
  [Read what roles can reach](#read-what-roles-can-reach).
- A call that fails for one resource, for example because access is denied, becomes a gap that
  names the operation. A region that is not enabled for the account or cannot be read becomes a gap
  that names the region and the operation, and the other regions are still collected. Invalid or
  missing credentials stop the command with exit code 2, as does a run in which every region fails.
- One run reads at most 500 agents, runtimes, gateways, targets, harnesses and knowledge bases, counted over
  all regions, with harnesses; the rest becomes a gap.
- AgentCore runtimes, gateways and gateway targets are read in the same run (see below).
- Whether an agent is logged (`audit_logging`) is read from the model invocation logging of its
  region and from the CloudTrail trails of its account. The agent is logged only if invocation
  logging delivers text data and a trail that is logging records `InvokeAgent` data events for
  every alias of the agent. If either is definitely off, the agent is not logged. If a call is
  denied, a trail has selectors that may exclude the agent (a filter on the alias, the event or
  the caller that wardscape cannot rule out) or a trail belongs to another account, such as an
  organization trail, or a CloudTrail Lake event data store exists in a scanned region while no trail covers the
  agent (wardscape does not read the store's selectors, and a store is listed only in the region
  that created it, so include that region in `--region`), the answer stays unknown and a gap says why. wardscape reads configuration
  only, never log contents, buckets or log groups. See [the specification](docs/specs/aws-logging.md).
- The model of an agent logs each request (`request_logging`) when the model invocation logging of
  its region delivers text data, and does not when that logging is off. GuardDuty AI Protection
  sets `threat_protection`: true when the region's detector is on with `AI_PROTECTION` enabled,
  false when it is off, missing or has the feature disabled, and unknown when the detector does not
  list the feature or a call fails. Bedrock has no network setting for a model, so
  `network_exposure` is a gap. Only status values are read; the detector id, its service role and
  its tags are dropped. See [the specification](docs/specs/deployment-settings-collectors.md).
- A Lambda function in the agent's account gives a tool with origin `application`. A function in
  another account gives an unknown origin, even in the same organization, because the collector
  cannot see who runs that account.
- A data source of an Amazon Bedrock managed knowledge base maps by its connector: the web crawler
  is untrusted input named by the hosts of its seed and sitemap URLs, the S3 connector is the
  bucket, and the Confluence, SharePoint, Salesforce, OneDrive and Google Drive connectors are
  inputs whose trust is unknown. Other connectors, such as Box or Zendesk, become a gap.

This policy grants the calls the collector makes, and nothing else:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "bedrock:ListAgents",
        "bedrock:GetAgent",
        "bedrock:ListAgentAliases",
        "bedrock:GetAgentVersion",
        "bedrock:ListAgentActionGroups",
        "bedrock:GetAgentActionGroup",
        "bedrock:ListAgentKnowledgeBases",
        "bedrock:ListKnowledgeBases",
        "bedrock:ListDataSources",
        "bedrock:GetDataSource",
        "bedrock:GetGuardrail",
        "bedrock-agentcore:ListAgentRuntimes",
        "bedrock-agentcore:GetAgentRuntime",
        "bedrock-agentcore:ListGateways",
        "bedrock-agentcore:GetGateway",
        "bedrock-agentcore:ListGatewayTargets",
        "bedrock-agentcore:GetGatewayTarget",
        "bedrock-agentcore:ListHarnesses",
        "bedrock-agentcore:GetHarness",
        "bedrock:GetModelInvocationLoggingConfiguration",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:ListEventDataStores",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "lambda:GetFunctionConfiguration",
        "lambda:GetPolicy",
        "lambda:ListAliases",
        "lambda:ListVersionsByFunction",
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion"
      ],
      "Resource": "*"
    }
  ]
}
```

The policy is the same for every region; limit `Resource` to the regions you name if you wish.

`GetAgent`, `GetAgentVersion` and `GetAgentActionGroup` return agent instructions and API schemas,
and `GetAgentRuntime` returns the environment variables of a runtime, which often hold secrets.
`GetHarness` returns the system prompt, the remote MCP headers and the environment variables of a
harness. The identity that runs the collector can read them, even though wardscape drops them. An identity
without the `bedrock-agentcore` actions gets gaps for the runtimes, gateways and harnesses instead. `GetRole` returns the trust policy of a role, which wardscape also drops.

### AgentCore runtimes and gateways

Each runtime is an agent that runs as its role. Each gateway target is a tool, and its outbound
OAuth or API key provider, or the gateway role, is an identity that the tool runs as. The policies
of runtime and gateway roles are read like those of agent roles. The origin of a tool follows the
type of the target: a Lambda function or runtime in the account is `application`, a remote MCP
server or connector is `third_party`, and a target that is only an OpenAPI or Smithy schema is
unknown, because the API is named inside the schema. Gateway policy engines are not read: the
reason of the gap `per_user_authorization` of each tool names the authorizer and whether an engine
enforces policies, but an engine is never counted as approval. Environment variables, descriptions,
schemas, instructions, endpoints and authorizer settings are dropped. See the
[specification](docs/specs/agentcore-collector.md).

A runtime is never logged (`audit_logging`) on AWS data alone. CloudTrail data events of the type
`AWS::BedrockAgentCore::Runtime` record who invoked the runtime and the outcome, but not the tool
calls that its code makes. Those are recorded by the data events of its gateways
(`AWS::BedrockAgentCore::Gateway`, `InvokeGateway`), and AWS does not record which gateways a
runtime calls. So each gateway tool gets `call_logging` from the trails that record its gateway,
and a manifest that lists the runtime's tools lets wardscape combine the two: a runtime is logged
when a trail records its invocations and every listed tool logs its calls, and not logged when a
trail does not record its invocations or a listed tool does not log its calls. Without a manifest
link the runtime stays unknown, with a gap `tool_call_logging`; a manifest that states
`audit_logging` closes it, and a manifest can state `call_logging` for a tool it describes. A gateway whose authorizer is `NONE` stays unknown, because its events
may name no caller. See the
[logging specification](docs/specs/aws-logging.md#agentcore-runtimes).

The code of a runtime also chooses its knowledge, guardrails, collaborators and AgentCore memory,
so each is a gap; a manifest that lists the runtime's `reads_memory` and `writes_memory` closes the
memory gaps.

AWS does not record which runtime calls which gateway, so wardscape does not guess. Every runtime
has a gap `tools` and every gateway tool a gap `callers`, except where an AgentCore harness states
the link (below). A manifest states the link with the
collected ids, and also who approves the calls:

```yaml
agents:
  eu-central-1/support_agent-AbC123:
    tools: [{eu-central-1/crm-gw/crm: human}]
tools:
  eu-central-1/crm-gw/crm: {}
```

#### Harnesses

An AgentCore harness lists its tools, so the runtime behind it needs no manifest for them. `collect
bedrock` reads each harness with `ListHarnesses` and `GetHarness` and gives the runtime's agent
observed `can_invoke` edges to the tools of each gateway the harness configures. `allowedTools`
narrows the links only where a selector names a whole target (`@crm/orders___*`); `@crm/*` and `@crm` select the whole gateway; any other selector
that could match the gateway links none of its tools and gives a gap. A remote MCP tool becomes a
`third_party` tool; other tool types give a gap. The agent keeps its `tools` gap, because callers of
`InvokeHarness` can replace the tools for each call. The system prompt, the MCP URL and headers and
the environment variables are dropped. See the
[specification](docs/specs/harness-gateway-links.md).

Code interpreter and browser tools are not collected yet.

## Read what roles can reach

The rule `identity_with_excess_access` compares what an identity can reach with what its agents
use. wardscape reads the access from the policies of the roles of agents and of the functions of
their action groups, so you need not state it in a manifest. Both the account collector and the
template collector do this. The account collector also reads the roles of AgentCore runtimes and
gateways. Policy documents are parsed and dropped at once; the snapshot keeps
only the level (`read`, `write` or `admin`) on each resource it holds: knowledge bases, the S3
buckets of data sources, the models of agents and the tools that Lambda functions run.

A snapshot has no node for a function, so a role on a function is a role on each tool that the
function runs. Invoking or reading a function is `read`, changing its code or configuration is
`write`, and changing who may call it, such as with `lambda:AddPermission` or a function URL, is
`admin`. An agent needs `read` on the tools it calls and a function role `read` on the tools it
runs; more is excess. A policy may name a version or alias of the function (`<arn>:prod`).

In a template, wardscape reads the `Policies` and `ManagedPolicyArns` of each `AWS::IAM::Role` and the
policy resources that name a role: `AWS::IAM::ManagedPolicy`, `AWS::IAM::Policy` and
`AWS::IAM::RolePolicy`.

wardscape also reads the resource policy of each function that runs a tool: from an account the
policies of the function, its versions and its aliases, and from a template its
`AWS::Lambda::Permission` resources. A statement that names the role's ARN adds to that role's
access. A grant to a service, such as `bedrock.amazonaws.com`, or to an account adds nothing, so a
role whose functions only Bedrock may invoke can pass without a manifest.

Whatever wardscape cannot decide is never a pass. The role gets the gap `roles` with the reasons,
and the rule reports `unknown` unless it already found excess:

- A condition, `NotAction` or `NotResource`, a deny that may apply to only part of a resource, and
  a value that a template leaves open, or an IAM policy variable such as `${aws:username}`, make
  access possible but not certain.
- A wildcard that also reaches resources outside the snapshot, such as `Resource: "*"`, keeps the
  access it gives to the resources in the snapshot and adds a reason.
- A permissions boundary hides what the role can really do, so the role gets no access, and a
  reason.
- Bucket policies, service control policies and session policies are not read. Because a bucket
  policy can grant more, a role in a snapshot with an S3 data source cannot pass until a person
  states its roles in a [manifest](#add-what-the-template-cannot-show). A manifest states a role on
  a tool by the tool's name, for example `roles: {SupportAssistant/lookup: read}`.
- A function policy that grants to every principal (`*`), or to a principal that may be the role,
  such as a session of it, is a reason. So is a function policy that could not be read: a refused
  call, more than 100 versions and aliases, a function in another account or region, or a function
  outside the template.
- A managed policy that a template names by ARN is not in the template, so it is a reason.
- A model, knowledge base, data store or tool function that an identity uses but that has no ARN
  to evaluate, such as a knowledge base outside the template or a function that the template takes
  from another stack, makes the role open.
- Access to resources the snapshot does not hold, and to Lambda resources other than functions,
  such as event source mappings and layers, is not evaluated.

An agent whose models, knowledge bases or tools are not known may use any of them. An AgentCore
runtime is such an agent, because its code chooses them. Read access of its role to a model,
knowledge base or tool is then `unknown`, not unused; `write` or `admin` on one still fails,
because an agent only reads or calls them. A manifest that states the runtime's `models`,
`knowledge` and `tools` lets the rule judge the role.

The specification is [docs/specs/iam-policies.md](docs/specs/iam-policies.md).

## Show Prowler results next to the findings

If you scan the same account with [Prowler](https://github.com/prowler-cloud/prowler), pass its
JSON-OCSF output to `scan`. Repeat the option for several files, for example one per region:

```console
$ wardscape scan snapshot.json --prowler prowler-eu-central-1.ocsf.json
```

A Prowler result is attached to a resource when its ARN matches the id that the account collector
gives: agents, knowledge bases, IAM roles and S3 buckets. Failed and manual results appear under
each finding whose resource or path contains that resource, and in a section of their own. Passed,
muted and unmatched results are only counted; the JSON report contains every matched result.

Prowler results are context. They never change the status or severity of a finding, or the exit
code. wardscape keeps only the check id, status, severity, check title and matched resource of each
result (the report shows the node id, such as `identity/credit-agents`, not the ARN), and
never Prowler's details, messages, resource data or account ids.

## Use it in CI

```console
$ uv run wardscape scan wardscape.yaml --format json --fail-on high --fail-on-unknown
```

| Format | Use |
|---|---|
| `text` | Reading in the terminal (default) |
| `json` | Processing with other tools |
| `sarif` | Code scanning services. Results point to the file, not to a line |
| `html` | Sharing a report that opens offline |

### GitHub Action

The repository's `action.yml` is a composite action. It installs wardscape from the checkout of the
tag or commit that your `uses:` line names, with the dependencies and build backend listed with
hashes in `action/requirements.txt` and `action/build-requirements.txt`, then runs `wardscape scan`
on each file you list. The package index is its only network access, and wardscape itself is never
taken from it. It needs a Linux or macOS runner with Python 3.12 or newer (`ubuntu-latest` has it;
otherwise run `actions/setup-python` first).

```yaml
- uses: mucoze/wardscape@v0.2.0
  with:
    paths: wardscape.yaml
    format: sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: wardscape-results
```

Inputs: `paths` (one file per line), `format`, `output-dir` (default `wardscape-results`), `fail-on`, `fail-on-unknown`, `evidence`, `prowler`
and `accept`, which work as the options of `wardscape scan`. `fail-on-unknown` takes `true` or
`false`. Reports other than `text` are written
to `output-dir`, one file per scanned file. Every file is scanned before the step fails. Pin the
`uses:` line to a commit to pin the action itself.

To list what an application is made of instead, `wardscape bom wardscape.yaml` writes a CycloneDX 1.6
AI bill of materials. It holds names and settings, no findings.

Reports describe weaknesses in your architecture, so control who can read them.

To block only new problems, compare the main branch with the proposed change:

```console
$ uv run wardscape diff main.yaml wardscape.yaml --fail-on high
```

A failure counts as resolved only if its rule now passes. Removed resources and missing information
are listed separately.

## Accept a risk

If you cannot fix a failure yet, list it in a file that you review with your code. Each entry names
one finding by its fingerprint, with an owner, a reason and an expiry date:

```yaml
version: 1
accepted:
  - fingerprint: "46985a870711215e6b1f61a097b07332"
    owner: platform-security
    reason: Audit logging ships with the audit platform.
    expires: 2026-09-30
```

```console
$ uv run wardscape scan wardscape.yaml --fail-on high --accept accepted-risks.yaml
```

An accepted failure keeps its status `fail` and its severity. Every format still lists it and counts
it as accepted, and SARIF marks it with a suppression. It does not count towards `--fail-on`, in
`scan` or `diff`, until the end of its expiry date. After that the failure counts again and the
entry is reported as expired. An entry that matches no failing finding is reported as unmatched. It
does not change the exit code. Unknown results cannot be accepted. A file that is malformed gives
exit code 2. Quote the fingerprint, because YAML reads a fingerprint of only digits as a number.
See [the specification](docs/specs/accepted-risks.md) and
[ADR 0009](docs/adr/0009-accepted-risks-and-exit-codes.md).

| Exit code | Meaning |
|---|---|
| 0 | The command finished and no requested threshold was met |
| 1 | A finding that is not accepted, or for `diff` a new finding that is not accepted, reached `--fail-on`, or `--fail-on-unknown` was set and the analysis is incomplete |
| 2 | The file could not be read, or the command was used incorrectly |

## Rules

| Rule | Severity | Reports |
|---|---|---|
| `untrusted_input_to_business_write` | critical | Routes from untrusted input, or a tool that another party controls, to a tool that writes to a business system |
| `untrusted_input_to_external_channel` | high | Routes from untrusted input, or a tool that another party controls, to an external recipient, through an agent that can read non-public data |
| `agent_bypasses_user_permissions` | high | Users who reach non-public data through an agent without having a role on it |
| `identity_with_excess_access` | high | Identities with roles that their agents do not use |
| `irreversible_tool_without_approval` | high | Agents that can take an irreversible action, or run code, without human approval |
| `tool_without_caller_authentication` | high | Tools that write to a business system or send to an outside recipient and take calls from anyone who can reach them, such as a gateway with no inbound authorizer |
| `mcp_server_not_pinned` | high | MCP servers that another party controls, or of unknown origin, without a pinned version |
| `delegation_without_caller_identity` | high | Delegations to an agent that works with its own identity, with no person approving each handover |
| `memory_poisoned_by_untrusted_input` | high | Untrusted content that an agent writes to memory other runs read, when the memory does not keep it apart |
| `memory_without_tenant_isolation` | high | Agent memory that can return another tenant's content |
| `retrieval_without_tenant_isolation` | high | Retrieval that can return another tenant's content |
| `unconfined_code_execution` | high | Tools that run code written by the model and can change any file or reach any host |
| `agent_without_audit_logging` | medium | Agents whose tool calls are not logged |
| `identity_shared_between_agents` | medium | Agents that run as the same identity |
| `model_without_network_restriction` | medium | Model deployments that accept requests from any address |
| `model_without_prompt_attack_filter` | medium | Models used by agents without a filter for prompt attacks |
| `shared_key_access_enabled` | medium | Models and indexes that accept a shared key |
| `untrusted_content_not_separated` | medium | Indexes that mix untrusted content with other content |
| `model_without_request_logging` | low | Model deployments whose requests the platform does not log |
| `model_without_threat_protection` | low | Model deployments whose requests no threat detection service inspects |

Every rule maps to at least one of the OWASP Top 10 for LLM Applications (2025), the OWASP Top 10
for Agentic Applications (2026), MITRE ATLAS and the NIST AI RMF; [coverage](docs/coverage.md) lists the
agentic risks. A mapping shows which risk a finding relates to. It does not establish compliance.

## Reading the results

- **"Most effective single changes"** lists the settings that resolve the most findings at once. It
  does not consider effort, because a snapshot cannot show it.
- **`unknown` is not `pass`.** If a value is missing from the snapshot, the rule says so.
- **Provenance is shown for every fact:** `observed` from an API, `declared` by a person or a
  template, or `inferred`.
- **A path shows that influence is possible.** It does not prove that an attack succeeds.
  Attack tests can add that evidence.

### Current limits

- Excess access is judged against the tools and relationships in the snapshot. Read access to a
  model, knowledge base or tool of an agent whose models, knowledge or tools are not known is
  `unknown`, but elsewhere an incomplete snapshot can make needed access look unused, such as a
  bucket that the code of a runtime reads.
- Access comes from identity policies only. A role in a snapshot with an S3 data store or a Lambda
  function is `unknown` until its roles are stated in a manifest, because bucket policies are not
  read, and neither are function policies of another account or region.
- Content returned by the application's own tools, such as a tool that fetches web pages, or
  written to a data store and read again later, is not yet treated as a source of untrusted input.
- Non-public data is recognized only in data stores, not in indexed documents or user messages.
- Controls such as human approval and tenant isolation are taken as stated. Their quality is not
  assessed.

## Snapshots

wardscape converts a manifest into a snapshot, which other tools can also generate directly as JSON.
The format is defined in [`schemas/snapshot.schema.json`](schemas/snapshot.schema.json). The JSON
report and the diff have schemas too: `wardscape schema report` and `wardscape schema diff`. What a
version change means is in [docs/versioning.md](docs/versioning.md). Manifests
and snapshots hold metadata only. Never put prompts, document contents or secrets in them, and treat
them as sensitive because they describe your architecture.

## Documentation

- [Vision](docs/vision.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)
- [Versioning and deprecation](docs/versioning.md)
- [Architecture decisions](docs/adr)
- [Threat model](docs/threat-model/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Governance](GOVERNANCE.md)

## License

[Apache-2.0](LICENSE)
