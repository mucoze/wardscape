# Specification: collect audit logging of Bedrock agents and AgentCore runtimes

Status: accepted.

## Problem

The attribute `audit_logging` of an agent is `unknown` for every agent that the account collector
reads, so the rule `agent_without_audit_logging` can only report `unknown` for a real account. The
configuration that answers it can be read: Bedrock model invocation logging per region, and
CloudTrail trails with their event selectors.

## Scope

- Read `GetModelInvocationLoggingConfiguration` once per region that holds a collected agent.
- Read `DescribeTrails`, `GetEventSelectors` and `GetTrailStatus` once per region that holds a
  collected agent, AgentCore runtime or gateway target, for the trails that apply to that region.
- Set `audit_logging` of each agent from these two readings, and add a gap that names the reason
  whenever it stays unknown.
- Set `Tool.call_logging` of each gateway target tool from the trails, and `audit_logging` of each
  AgentCore runtime from the trails and the manifest link, as described in
  [AgentCore runtimes](#agentcore-runtimes).
- Read configuration only. Never read the logs, the buckets or the log groups.

## Out of scope

- Reading the log events of a gateway, or which runtime made a call. Gateway data events are only
  checked for configuration, as in [AgentCore runtimes](#agentcore-runtimes).
- AgentCore observability: the application and usage logs and spans that runtimes and gateways
  deliver to CloudWatch Logs, S3 or Firehose. They name neither the caller nor the user.
- Reading the selectors of event data stores, which would let a Lake-only account pass.
- Whether the log destination exists, is encrypted or keeps logs long enough. Whether log file
  validation is on. Who can change or delete the trail.
- The CloudFormation collector: it keeps `audit_logging` unknown, as before.
- CloudWatch Logs of Lambda functions behind action groups.
- Agent traces. They come back per `InvokeAgent` request and have no configuration to read.
- A gateway node kind, and a link between runtime and gateway that a collector guesses. The
  manifest states it.

## What counts as logged

The attribute means: tool calls are logged with the agent, the user and the outcome. Two sources
together give that.

1. **Model invocation logging** records what the agent sent to and got from the model, which
   includes the tool calls the model chose. It is on when `loggingConfig` has a CloudWatch Logs or
   an S3 destination and `textDataDeliveryEnabled` is `true`. Without text delivery the tool calls
   are not in the log. It is a setting of the region and applies to every agent in it.
2. **CloudTrail data events for the agent alias** record who invoked the agent (the caller), which
   agent and when, and whether the call failed. Such a trail covers an agent when all hold:
   - it is logging (`GetTrailStatus.IsLogging` is `true`);
   - it applies to the region: it is a multi-region trail, or its home region is the region;
   - it belongs to the account of the agent;
   - an advanced event selector records the data events of the type `AWS::Bedrock::AgentAlias`
     with no condition that can exclude an alias of the agent.

An agent is **logged** (`true`) only if both sources are on and cover it.

## When it is `false`

A source that is definitely off makes the agent not logged, even if the other source is unknown:

- The response of `GetModelInvocationLoggingConfiguration` holds no configuration, no destination,
  or `textDataDeliveryEnabled` is `false`.
- Every trail that could apply was read completely, none covers the agent, and the region has no
  CloudTrail Lake event data store in a scanned region (see below). That includes no
  trail at all, trails that are not logging, trails with only management events or basic event
  selectors (basic selectors cannot select Bedrock agent aliases), and advanced selectors for other
  resource types, other event categories or only other aliases.

## When it stays unknown

`audit_logging` stays `None`, with the gap `agent/<region>/<id>.audit_logging`, if neither source is
definitely off and one of these holds:

- a call is denied or fails (`GetModelInvocationLoggingConfiguration`, `DescribeTrails`,
  `GetEventSelectors`, `GetTrailStatus`), or its response lacks the field that decides;
- a trail may exclude the agent: its selector filters `resources.ARN` with an operator other than
  `StartsWith`, or with a `StartsWith` value that covers only some aliases of the agent, or filters
  `eventName`, `eventCategory` or `resources.type` with an operator other than `Equals`, or filters
  on `readOnly`, on the caller or on any other field. The collector does not guess what such a
  condition matches. A `StartsWith` for only other agents' aliases, or an `eventName` `Equals`
  without `InvokeAgent`, is not unknown: it records nothing of this agent;
- a CloudTrail Lake event data store exists in any scanned region and no trail covers the agent.
  Event data stores also record agent alias data events. Their selectors are not read, so the
  collector cannot tell whether one records the agent, and it does not guess. `ListEventDataStores`
  lists only the stores created in the region of the call, so after all regions are read it is
  called in every scanned region, and a store in one counts for the agents of all. It is called
  only if some agent has no covering trail and model logging is not definitely off, or some
  AgentCore runtime or gateway with targets has no covering trail. A denied call
  in any scanned region is unknown too. A store created in a region that is not scanned is not
  seen: scan the store's region as well;
- a trail has no ARN, or no home region while it is not multi-region, or `GetTrailStatus` gives no
  boolean `IsLogging`, or `GetEventSelectors` gives neither basic nor advanced selectors;
- a trail belongs to another account, such as an organization trail from a management account. Its
  selectors may be unreadable from here, and the collector cannot see who changes it. This never
  turns a covered agent into unknown: a covering trail of the agent's own account is enough;
- the agent's ARN is missing from the response, so the alias ARNs cannot be matched.

Unknown is never `true`. A reading that is partly unknown and partly covered stays unknown.

## AgentCore runtimes

A runtime is an agent whose code calls its tools, so no configuration states its tool calls. Two
records would together give the attribute:

1. **Runtime data events** record who invoked the runtime, which runtime, when, and the response
   status. Their resource type is `AWS::BedrockAgentCore::Runtime`; the events that invoke a
   runtime are `InvokeAgentRuntime`, `InvokeAgentRuntimeCommand`,
   `InvokeAgentRuntimeCommandShell` and `InvokeAgentRuntimeProxy`, and `resources.ARN` is the
   runtime ARN. They hold no tool call. Runtime application logs carry the request payload but no
   caller, so nothing else records who invoked the runtime.
2. **Gateway data events** (`InvokeGateway`, type `AWS::BedrockAgentCore::Gateway`) record each
   tool call through a gateway with the caller's token claims and the outcome. AWS does not record
   which gateways a runtime calls, and the code may call tools without a gateway
   ([agentcore-collector.md](agentcore-collector.md), item 6). So a gateway setting alone cannot
   show that the tool calls of a given runtime are logged. A manifest states the link.

The collector therefore sets `Tool.call_logging` on every gateway target tool from the trails that
record `InvokeGateway` for its gateway (`gateway_events`: the gateway ARN is the prefix, the event
is `InvokeGateway`, the list is complete), and leaves `audit_logging` of the runtime to the manifest
merge:

- **Gateway, `call_logging`.** `false` when no logging trail records the gateway, every trail was
  read completely and no scanned region has an event data store. `true` when a trail covers it and
  its authorizer is `CUSTOM_JWT`, `AWS_IAM` or `AUTHENTICATE_ONLY`; the data events then name the
  caller (JWT claims, or the IAM identity, which is assumed from the inbound authorization page
  and not yet confirmed by a real event). With authorizer `NONE` or an authorizer that is not
  stated it stays unknown with the gap "the gateway does not authenticate callers, so its data
  events may name no caller": unknown, not `false`, because the events still exist. In every other
  case it is unknown with the reasons of an agent. Gaps are
  `tool/<region>/<gateway>/<target>.call_logging`.
- **Runtime marker.** A runtime whose invocations a trail covers gets the gap
  `agent/<key>.tool_call_logging` instead of `.audit_logging`, with the reason that a trail records
  its invocations and its tool calls are logged only by the gateways it calls. Only the manifest
  merge understands this field. A runtime whose invocations are unknown keeps
  `agent/<key>.audit_logging`.
- **Merge.** For each `tool_call_logging` gap: a manifest `audit_logging` wins, unless the listed
  tools give the other definite answer, which makes it unknown with the "disagree" gap. Otherwise,
  when the manifest states the tools (no `agent/<key>.tools` gap is left), any listed tool with
  `call_logging: false` gives `false`; all `true`, or `tools: []`, gives `true`; anything else
  keeps the gap. This never applies to Bedrock agents, whose model invocation logging already
  records their tool calls.

So a runtime is `true` only when a trail records its invocations and either every tool the manifest
lists logs its calls, or the manifest states `audit_logging: true` and no listed tool contradicts it.
A manifest can also state `call_logging` for a tool it describes, which closes that tool's gap:

- **`false`** when no logging trail of the runtime's account records its invocations, every trail
  that could apply was read completely, and no scanned region has an event data store, exactly as
  for an agent with no covering trail. Model invocation logging does not count: the runtime states
  no model.
- **unknown** in every other case. The reasons are the ones that an agent would get: a denied call,
  a selector that may exclude the runtime, a trail of another account, an event data store, or a
  runtime without an ARN.

A selector covers a runtime under the rules for agent aliases, with these differences:
`resources.type` must equal `AWS::BedrockAgentCore::Runtime`;
`AWS::BedrockAgentCore::RuntimeEndpoint` is unknown, because AWS does not document which events it
records; a `StartsWith` value covers when it is a prefix of the runtime ARN; and an `eventName`
filter that keeps any of the four invocation events is unknown, because AWS does not list every
event of a runtime invocation. One that keeps none of them is `NONE`.

## Design

1. The pure logic is in `collectors/aws_logging.py`: `model_logging(response)` returns
   `True`, `False` or `None`; `selector_coverage(response, events)` returns `COVERED`, `NONE` or
   `UNKNOWN`, where `events` names the resource type, the invocation events and the ARN prefix of
   one agent, runtime or gateway (`alias_events`, `runtime_events`, `gateway_events`). It works on plain dictionaries, so the
   logic is tested without a client.
2. The alias prefix of an agent is its agent ARN with `:agent/` replaced by `:agent-alias/` and a
   trailing `/`. A `StartsWith` value that is a prefix of it covers every alias of the agent; a value
   that extends it covers only some aliases, which is unknown; a value that neither extends nor is a
   prefix of it matches none, which is `NONE`.
3. Several selectors of a trail, and several trails, are alternatives: one that covers is enough.
   Several conditions inside one selector all apply: one that excludes the agent makes the selector
   `NONE`, and otherwise one that is unclear makes it `UNKNOWN`.
4. A trail's status is read only for a trail whose selectors cover the agent. Selectors and
   status are read once per trail and region, for agents, runtimes and gateways together.
5. `Clients` gains a `cloudtrail` client. `DescribeTrails` includes shadow trails, so a
   multi-region trail is read from every region. `GetEventSelectors` and `GetTrailStatus` take the
   trail ARN. A call that fails stays unknown for the agents it concerns; it is not a failure of
   the run.
6. Gaps of the calls use the scopes `region/<region>.model_logging`, `region/<region>.trails`,
   `region/<region>.trail_selectors`, `region/<region>.trail_status` and
   `region/<region>.event_data_stores`, with the reason
   `<Operation> failed: <code>`. They hold no trail name, bucket, log group or account id.
7. Only the booleans and the selector fields above are read. Destinations, role ARNs, bucket names,
   KMS keys and trail names are dropped at once and never stored.

## Permissions

The policy in the README gains `bedrock:GetModelInvocationLoggingConfiguration`,
`cloudtrail:DescribeTrails`, `cloudtrail:GetEventSelectors`, `cloudtrail:GetTrailStatus` and
`cloudtrail:ListEventDataStores`. None of
them returns log contents.

## Threat model

Trail and logging configuration names the buckets and log groups where logs live, which helps an
attacker find them; wardscape drops those values. A trail that looks like it covers an agent but
excludes it by a condition would give a false pass; any condition the collector does not understand
gives unknown. A denied call must not look like missing logging, nor like logging: it is unknown.

## Acceptance criteria

- [x] Unit tests of the pure logic for each selector shape, and Stubber tests for each combination
      of model logging (on, off, text delivery off, denied) and trail (covers, none, not logging,
      may exclude, other account, denied selectors, denied status, denied trails).
- [x] A denied call, a trail that may exclude an agent and a trail of another account never give
      `true`.
- [x] No destination, trail name or account id reaches the snapshot.
- [x] README (policy and meaning), threat model and `bedrock-api-collector.md` are updated; the
      TODO line is ticked.
- [x] Golden files are reviewed, not regenerated to pass.
- [x] Runtimes: unit tests of the runtime selector rules, and Stubber tests that a runtime with no
      covering trail is `false`, a covering trail leaves it unknown with its gap, and a denied
      call, an event data store and a selector that may exclude it keep it unknown. Bedrock agents
      in the same region read the trails once and keep their results.
- [x] README, threat model and `agentcore-collector.md` say how runtimes are read.
- [x] Gateways: Stubber tests that a gateway with no covering trail is `false`, a covering trail with
      a named-caller authorizer (`CUSTOM_JWT`, `AWS_IAM`, `AUTHENTICATE_ONLY`) is `true`, authorizer
      `NONE`, a selector that may exclude the gateway, an event data store and a denied call stay
      unknown, and tests of the manifest merge for each case of the Merge bullet that a manifest can
      reach: manifest value against tools, false, true, empty tools list and a tool outside a gateway.
