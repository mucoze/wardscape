# Read Amazon Bedrock agents from an AWS account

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

Repeat `--profile` to read several accounts into one snapshot, for example
`--profile prod --profile staging`: each profile is one account, read with the regions you name.
The profile name goes into every id after its kind (`agent/prod/eu-central-1/AB12CD34EF`), so two
accounts never merge, and a manifest key carries it too. The source names the accounts
(`bedrock:eu-central-1@prod,staging`). An account that cannot be read becomes a gap named
`account.<profile>` and the others are still collected; if none can be read, the command exits with
2. The limit counts all accounts together. A profile name may hold only letters, digits, `_` and
`-`. Accounts are not listed through AWS Organizations and no role is assumed by wardscape; a
profile can assume a role in your AWS configuration. See [the specification](../specs/aws-accounts.md).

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
  [Read what roles can reach](role-access.md).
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
  only, never log contents, buckets or log groups. See [the specification](../specs/aws-logging.md).
- The model of an agent logs each request (`request_logging`) when the model invocation logging of
  its region delivers text data, and does not when that logging is off. GuardDuty AI Protection
  sets `threat_protection`: true when the region's detector is on with `AI_PROTECTION` enabled,
  false when it is off, missing or has the feature disabled, and unknown when the detector does not
  list the feature or a call fails. Bedrock has no network setting for a model, so
  `network_exposure` is a gap. Only status values are read; the detector id, its service role and
  its tags are dropped. See [the specification](../specs/deployment-settings-collectors.md).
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


## AgentCore runtimes and gateways

Each runtime is an agent that runs as its role. Each gateway target is a tool, and its outbound
OAuth or API key provider, or the gateway role, is an identity that the tool runs as. The policies
of runtime and gateway roles are read like those of agent roles. The origin of a tool follows the
type of the target: a Lambda function or runtime in the account is `application`, a remote MCP
server or connector is `third_party`, and a target that is only an OpenAPI or Smithy schema is
unknown, because the API is named inside the schema. Gateway policy engines are not read: the
reason of the gap `per_user_authorization` of each tool names the authorizer and whether an engine
enforces policies, but an engine is never counted as approval. Environment variables, descriptions,
schemas, instructions, endpoints and authorizer settings are dropped. See the
[specification](../specs/agentcore-collector.md).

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
[logging specification](../specs/aws-logging.md#agentcore-runtimes).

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

### Harnesses

An AgentCore harness lists its tools, so the runtime behind it needs no manifest for them. `collect
bedrock` reads each harness with `ListHarnesses` and `GetHarness` and gives the runtime's agent
observed `can_invoke` edges to the tools of each gateway the harness configures. `allowedTools`
narrows the links only where a selector names a whole target (`@crm/orders___*`); `@crm/*` and `@crm` select the whole gateway; any other selector
that could match the gateway links none of its tools and gives a gap. A remote MCP tool becomes a
`third_party` tool; other tool types give a gap. The agent keeps its `tools` gap, because callers of
`InvokeHarness` can replace the tools for each call. The system prompt, the MCP URL and headers and
the environment variables are dropped. See the
[specification](../specs/harness-gateway-links.md).

Code interpreter and browser tools are not collected yet.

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
