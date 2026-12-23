# Specification: link harness-backed runtimes to their gateways' tools

Status: accepted.

## Problem

[agentcore-collector.md](agentcore-collector.md), item 6, leaves every runtime without a link to a
gateway, because a runtime that runs its own code holds the gateway URL in that code. An AgentCore
harness is different: it is a managed agent whose configuration lists its tools, among them the
gateways it uses. The runtime behind a harness is therefore linked to gateway tools by data that AWS
returns, not by a person's statement, and no manifest should be needed for those paths.

## Scope

- `wardscape collect bedrock` also calls `ListHarnesses` and `GetHarness` of
  `bedrock-agentcore-control` in each region, after the runtimes and gateways. botocore 1.45.6 has
  both. The IAM actions are `bedrock-agentcore:ListHarnesses` and `bedrock-agentcore:GetHarness`.
- A harness whose `environment.agentCoreRuntimeEnvironment.agentRuntimeId` is set is linked to the
  tools of the gateways it configures, and to the remote MCP servers it configures.

## Out of scope

- Harness models, memory, skills, hooks, truncation, execution role and authorizer.
- Reading CloudTrail events, X-Ray or log spans. See Decisions.
- Harnesses in CloudFormation templates; `collect cloudformation` is unchanged.
- A gateway of another region than the harness: the gateway is not collected by that region's run,
  so it gives a gap.

## Design

1. **Which fields are kept.** From `GetHarness` only: harness id, name, ARN and version; for each
   tool its `type`, `name`, and for `agentcore_gateway` the `gatewayArn`; `allowedTools`; and the
   runtime id. Everything else is dropped at once and never logged: `systemPrompt`, the URL and
   headers of `remoteMcp`, `environmentVariables`, `inlineFunction` schemas and descriptions,
   `skills`, model settings and all other fields. Every string that is kept is untrusted text: it is
   checked against a fixed shape before it becomes part of a key or a reason: ids and tool names
   must be letters, digits, `_` and `-`; a tool of another shape or an unknown type is left out and
   gives the gap of item 7 without repeating the value.
2. **Agent.** The agent key is `<region>/<agentRuntimeId>`, as for a runtime. The botocore model of
   `ListAgentRuntimes` says only that it lists runtimes and does not say whether the runtime that
   backs a harness is among them, so both cases are handled: if the key was collected, the harness
   adds its links to that agent; if not, the harness adds the agent, named by the harness name, with
   the gaps of any runtime (item 6 of the runtime specification) and no role, because the harness
   role is not copied. A harness without a runtime id adds no agent and gives the gap of item 7.
3. **Gateway tools.** Each tool of type `agentcore_gateway` whose `gatewayArn` is the ARN of a gateway
   of this run adds `can_invoke` edges, provenance `observed`, from the agent to the tools of that
   gateway, subject to item 4. A `gatewayArn` that is not collected links nothing and gives a gap.
4. **Narrowing by `allowedTools`.** The AWS documentation (harness tools, supported patterns) names
   selectors: `*`, built-in names and globs, `@builtin`, `@<name>` for all tools of a configured tool,
   `@<name>/<target>___<tool>` for one gateway tool and `@<name>/<glob>` (`@<name>/*` is the whole gateway), where `<name>` is the
   `name` of the configured tool. For one gateway tool named `<name>`:

   | Selectors of `allowedTools` | Links |
   |---|---|
   | omitted, empty or containing `*`, `@<name>` or `@<name>/*` | every target of the gateway |
   | `@<name>/<target>___*` where `<target>` is a collected target | that target; one such selector per target |
   | no selector that can match this tool | none, and no gap: the harness excludes it |
   | any other selector that can match it: `@<name>/` with any other tool part, or a glob in the name part such as `@*/x` | none of the gateway's tools, and a gap |

   A selector for one tool of a target names part of a target; the tool node stands for the target, so
   no link is made. Built-in selectors and selectors of other configured tools cannot match.
   An omitted `allowedTools` is read as no narrowing, because the documentation does not say whether
   configured tools are left out; over-linking is the safer error.
5. **Remote MCP tools.** A configured tool of type `remote_mcp` that `allowedTools` can select becomes
   the tool `tool/<region>/<harnessId>/<name>` with origin `third_party`, like an MCP server target,
   linked by `can_invoke` from the agent. The URL, the headers and the authentication are not kept, so
   the tool has the gaps `reads`, `writes`, `sends_to`, `effect` and `identity`.
6. **Other tool types.** `agentcore_browser`, `agentcore_code_interpreter`, `inline_function` and any
   type that is not known add no node. They give the gap `harness/<key>.tools`, which names the types.
7. **Gaps.**
   - `agent/<key>.tools` stays, with the reason that `InvokeHarness` callers can replace `tools` and
     `allowedTools` for each call, so the configuration is not the complete tool set.
   - `tool/<gateway key>/<target>.callers` of a linked tool closes; the tool is called by the harness.
   - `harness/<key>.tools` collects what the mapping could not link: other tool types, a gateway that
     is not collected and a selector that matches part of a target.
   - A denied call gives a gap that names the operation and the code: `region/<region>.harnesses` for
     `ListHarnesses`, `harness/<key>.tools` for `GetHarness`. Error text never carries the AWS message.
     A region whose AgentCore endpoint cannot be reached gives `region/<region>.agentcore`, as before.
8. **Limit.** Each harness counts as one resource towards `MAX_RESOURCES`.
9. **Records.** `bedrock.py` gains `Harness` and `HarnessTool` on `Estate`. The mapping builds the
   edges, so a template collector could fill the same records. The snapshot schema does not change.

## Threat model

New assets: system prompts, remote MCP headers, environment variables and skill sources returned by
`GetHarness` to the identity that runs the collector. New trust boundary: a harness response; anyone
who can edit a harness controls its tool names and selectors. [The threat model](../threat-model/README.md)
gets rows for both, one for the tool list taken as the full tool set, and a changed row for the
runtime-to-gateway link.

## Decisions

- **Telemetry is not read for this link.** We compared CloudTrail `InvokeGateway` data events,
  the X-Ray service graph and AgentCore spans in CloudWatch Logs. CloudTrail names the JWT subject
  for a JWT gateway, not a runtime; it cannot be read with `LookupEvents`; it costs money per event
  and needs permission to read every event of a trail. X-Ray names nodes by service name without an
  ARN, shows an edge only if the gateway continues the caller's trace, which AWS does not document,
  and an unindexed trace gives an empty graph. Spans sit in log groups that also hold prompts and
  tool data, and `logs:StartQuery` is granted per log group, so the permission reads prompts. The
  configuration of the harness states the link for every call, needs no prompt access and costs
  nothing extra.
- **The tool list stays a gap.** `InvokeHarness` accepts `tools` and `allowedTools` per call, which
  override the harness. The configuration is what a caller gets by default, not a guarantee.
- **A tool is linked as a target.** A selector that names part of a target links nothing, because a
  gateway tool node is a target and the part may be excluded. It keeps a gap.
- **Origin of a linked gateway tool does not change.** The link adds the caller, not what the tool does.

## Acceptance criteria

- [x] Stubber checks every request and response of `ListHarnesses` and `GetHarness` against the model.
- [x] A gateway tool of a harness links to every target, to named targets, or to none, as in item 4.
- [x] `remote_mcp` gives a `third_party` tool; other types give the gap of item 6.
- [x] A harness runtime that `ListAgentRuntimes` returns and one it does not both give one agent.
- [x] An uncollected gateway ARN gives a gap and no edge.
- [x] The `callers` gap of a linked tool closes; `agent/<key>.tools` stays with the per-call reason.
- [x] A denied `ListHarnesses` or `GetHarness` gives a gap with operation and code.
- [x] A canary test finds no dropped field in any node, edge, gap or error.
- [x] The README policy lists the two actions. The threat model and `TODO.md` are updated. Golden
      files are reviewed, not regenerated.
