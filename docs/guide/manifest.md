# Describe your application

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
`data_stores.contracts`. The [full example](../../examples/fleet-finance/wardscape.yaml) uses every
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
[gateway-authorization.md](../specs/gateway-authorization.md) gives the reasons.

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


## MCP servers, delegation and memory

Four rules read these (see [Rules](../../README.md#rules)). The manifest states them like this:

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
that cannot tell, such as the [project collector](project-files.md) or
`collect bedrock` for an AgentCore runtime, reports one. Each report format then says how many agents
the two memory rules could not judge (`memory_unjudged_agents` in JSON), as it does for the path
rules. The specification is
[mcp-delegation-memory.md](../specs/mcp-delegation-memory.md).

## Combine a manifest with a collector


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

With the [example manifest](../../examples/bedrock-assistant/wardscape.yaml) the snapshot has no gaps,
and the report shows two critical paths to the credit API: from customer email, and from the web
pages that the knowledge base crawls.

## Snapshots

wardscape converts a manifest into a snapshot, which other tools can also generate directly as JSON.
The format is defined in [`schemas/snapshot.schema.json`](../../schemas/snapshot.schema.json). The JSON
report and the diff have schemas too: `wardscape schema report` and `wardscape schema diff`. What a
version change means is in [docs/versioning.md](../versioning.md). Manifests
and snapshots hold metadata only. Never put prompts, document contents or secrets in them, and treat
them as sensitive because they describe your architecture.
