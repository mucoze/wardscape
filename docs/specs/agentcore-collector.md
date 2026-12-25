# Specification: collect Amazon Bedrock AgentCore runtimes, gateways and targets

Status: accepted.

## Problem

Teams now run agents as AgentCore runtimes and give them tools through AgentCore gateways. The
account collector reads only Bedrock agents, so an account that uses AgentCore looks empty or
partly empty: no agent, no tools, and no sign of a tool that another party controls. A gateway
target can be a remote MCP server, and its output enters the agent as a trusted tool result.

AWS does not record which runtime calls which gateway. The runtime is code in a container or an
archive, and it holds a gateway URL that no API returns. This cannot be collected; it can only be
stated by a person. Guessing it from names or from the same account would invent paths.

## Scope

- `wardscape collect bedrock` also reads AgentCore from the `bedrock-agentcore-control` service, in
  each region of the run, with these calls: `ListAgentRuntimes`, `GetAgentRuntime`, `ListGateways`,
  `GetGateway`, `ListGatewayTargets`, `GetGatewayTarget`. botocore 1.45.6 has all six.
- A runtime becomes an agent. A gateway target becomes a tool. An outbound credential provider
  becomes an identity. The gateway's policy engine becomes the reason of a gap, and its inbound authorizer the
  reason of a gap and `caller_authentication` of its tools ([gateway-authorization.md](gateway-authorization.md)).
- The mapping works on the records of `collectors/bedrock.py`, so every collector of Bedrock
  resources can fill it.
- The link between a runtime and a gateway comes only from a manifest, or from the configuration of
  a harness ([harness-gateway-links.md](harness-gateway-links.md)); without either a gap.

## Out of scope

- Code interpreter and browser tools. See Decisions.
- AgentCore memory, evaluators, registries, payments and workload identities.
- Reading CloudFormation `AWS::BedrockAgentCore::*` resources. See Decisions.
- Reading the policies of a policy engine (`ListPolicies`, `GetPolicy`). See Decisions.
- Harnesses, except their tool lists ([harness-gateway-links.md](harness-gateway-links.md)).
- Runtime endpoints, and versions other than the latest.
- Reading the log events of a runtime or gateway. [aws-logging.md](aws-logging.md) sets
  `audit_logging` of a runtime from the trails that record its invocations and `call_logging` of
  each gateway tool from the trails that record `InvokeGateway`.
- Reading the target of a gateway target: schemas, tool lists and server contents.

## Design

1. **Runtime to agent.** Each runtime of `ListAgentRuntimes` is read with `GetAgentRuntime`, which
   returns the latest version. The agent key is `<region>/<agentRuntimeId>`, so a manifest keeps
   matching after a new version. The name is `agentRuntimeName`. `roleArn` gives the identity the
   agent runs as, as for a Bedrock agent, and its policies are read as described in
   [iam-policies.md](iam-policies.md), section 8. A runtime states no model, so the agent has the
   usual model placeholder and the gap `agent/<key>.models`, and the placeholder's prompt attack
   filter is unknown, not absent. The code of a runtime chooses its tools, knowledge, guardrails,
   collaborators and AgentCore memory, so each has a gap (`tools`, `knowledge`, `guardrail`,
   `delegates_to`, `reads_memory` and `writes_memory`); the `users`
   and `inputs` gaps are those of every agent. The mapping builds these gaps from the record, so a
   template collector gets the same result.
2. **Inbound authorizer.** `authorizerConfiguration` with a `customJWTAuthorizer` means callers
   present a token from an identity provider; without it, callers sign requests with IAM. Only that
   kind is kept, in the reason of the gap `agent/<key>.users`: "callers present JWT credentials; ..." or
   "callers present IAM credentials; ...". The discovery URL, audiences, clients, scopes and claims are not kept. Who holds
   access is not stated either way, so the gap stays until a manifest names user groups.
3. **Gateway target to tool.** Each gateway of `ListGateways` has its targets listed with
   `ListGatewayTargets` and read with `GetGatewayTarget`. The tool is
   `tool/<region>/<gatewayId>/<target name>`, named by the target. The gateway is not a node: no
   node kind stands for a thing that tools sit behind, and the model has no field that a gateway
   would fill. Origin follows `targetType`:

   | `targetType` | Origin | Why |
   |---|---|---|
   | `LAMBDA` | `application` if the function is in the gateway's account, else unknown with the gap `origin` | As for an action group |
   | `API_GATEWAY` | `application` | AWS requires the REST API to be in the gateway's account and region |
   | `AGENTCORE_RUNTIME` | `application` if the runtime ARN is in the gateway's account, else unknown | Same rule as a function |
   | `MCP_SERVER`, `PASSTHROUGH` | `third_party`, unless the endpoint is the invocation URL of a collected runtime, then `application` | A server outside the account controls descriptions and results |
   | `CONNECTOR`, `HTTP_CONNECTOR` | `third_party` | A SaaS service sits behind it |
   | `OPEN_API_SCHEMA`, `SMITHY_MODEL` | unknown, with the gap `origin` | The API is named only inside a schema, which is dropped |
   | any other, such as `PROVIDER` | unknown, with the gap `origin`, and the gap `effect` | The type is not mapped |

   The type comes from the list summary and, where that leaves it out, from which member of
   `targetConfiguration` is present. A target that cannot be read keeps the type of its summary,
   with an unknown origin where the type needs the details (Lambda, runtime, MCP server and passthrough). The gaps `identity`, and `effect` where the summary has no
   type, carry the reason of the failed call. The endpoint test parses the URL: the host must be `bedrock-agentcore.<region>.amazonaws.com` of
   the gateway's region and the path `/runtimes/<ARN>/invocations`, where the decoded ARN is that of a
   runtime that this run collected in the same region. A URL that only mentions an ARN elsewhere
   stays `third_party`. The
   endpoint itself is never kept. Every tool has the gaps `reads`, `writes`, `sends_to` and `effect`,
   because no call states what a target does. A `LAMBDA` target also reads the function's role with
   `GetFunctionConfiguration`, and the tool runs as it. A tool with no identity from item 4 has the gap `identity`: the gateway calls the target with the
   caller's credentials or states none.
4. **Outbound credential providers.** `credentialProviderConfigurations` of a target give
   identities:

   | `credentialProviderType` | Identity |
   |---|---|
   | `OAUTH`, `API_KEY` | `identity/<region>/credential/<provider name>`, the last part of `providerArn` |
   | `GATEWAY_IAM_ROLE` | the gateway's `roleArn`, as for a role |
   | `CALLER_IAM_CREDENTIALS`, `JWT_PASSTHROUGH`, `JWT_SVID` | none: the credential is the caller's or is made per call |

   The tool runs as each identity, with a `runs_as` relationship. The gateway's role is read like
   a runtime's role (iam-policies.md, section 8); an OAuth or API key identity is not an IAM role,
   so it keeps the usual `roles` gap. Scopes, grant types, parameter names, prefixes and return
   URLs are dropped. The provider itself is not read, so its secret is never touched.
5. **Policy engine.** `GetGateway` returns `policyEngineConfiguration` with an ARN and a mode,
   `ENFORCE` or `LOG_ONLY`. The engine alone gives no approval and no per-user authorization: its
   policies may permit everything, and they are not read. So the relationship `can_invoke` states no
   approval from AWS data, and `per_user_authorization` stays unknown. The gap `per_user_authorization`
   of each tool of the gateway says what is known: "gateway authorizer: JWT; policy engine enforces (policies not read)", with the authorizer type
   (`CUSTOM_JWT`, `AWS_IAM`, `NONE`, `AUTHENTICATE_ONLY`) and "no policy engine", "policy engine
   only logs" or "policy engine: mode not known". The authorizer type also sets `caller_authentication` of each tool, as
   [gateway-authorization.md](gateway-authorization.md) decides. A manifest closes the gap
   by stating the attribute, and states approval on the relationship, as for any tool.
6. **The link between runtime and gateway.** Only a harness gives the collector a `can_invoke`
   relationship from a runtime ([harness-gateway-links.md](harness-gateway-links.md)). For any other
   runtime and tool:
   - every runtime has the gap `agent/<key>.tools`: "AWS does not record which gateways the runtime
     calls; a manifest states them";
   - every gateway tool has the gap `tool/<key>.callers`: "AWS does not record which runtimes call
     the gateway; a manifest states them".

   A manifest states the link with the existing format, naming the collected ids:
   `agents: {eu-central-1/RT1: {tools: [eu-central-1/GW1/crm]}}` with `tools: {eu-central-1/GW1/crm: {}}`.
   The first gap closes when the manifest states `tools` for the agent. The second closes when a
   manifest agent can invoke the tool; this and the `tool_call_logging` merge below are the changes to `supplement.py`. Until then the
   tools have no relationship to an agent, so no path rule reports them, and the gaps say why.

   Gateway data event logging joins here. Each gateway tool has `call_logging`, the value of its
   gateway (all targets share one setting), and a runtime whose invocations a trail records has the
   gap `agent/<key>.tool_call_logging`. When a manifest states the runtime's tools, the merge
   combines them into `audit_logging` of the runtime, as [aws-logging.md](aws-logging.md) describes.
7. **Calls and failures.** All calls are read-only and paginated with `nextToken`; a gateway
   identifier is the gateway id. A denied call becomes a gap that names the operation and the code,
   never `pass`: `region/<region>.runtimes` for `ListAgentRuntimes`, `region/<region>.gateways` for
   `ListGateways`, `agent/<key>` for `GetAgentRuntime` (the runtime is not collected),
   `gateway/<key>.targets` for `ListGatewayTargets` and for `GetGateway` (the gateway's targets are
   not collected) and `tool/<key>.origin` for `GetGatewayTarget` (the tool is collected with an
   unknown origin from the list summary's type). A region where a call fails before AWS answers (an endpoint that is missing, a timeout) gives the
   gap `region/<region>.agentcore` and does not stop the Bedrock agents of that region. Invalid
   credentials stop the run, as before. Error text names the operation and the code, never the AWS
   message.
8. **Limit.** Each runtime, gateway and target counts as one resource towards `MAX_RESOURCES`, with
   the agents and knowledge bases of all regions.
9. **What is received but never kept.** `GetAgentRuntime` returns environment variables, a
   description, the artifact (container image URI or code location), the authorizer, network
   settings and the workload identity. `GetGateway` returns a description, instructions of the MCP
   protocol configuration, the URL, interceptors, a KMS key and a web ACL. `GetGatewayTarget`
   returns a description, schemas, endpoints, credential parameters and authorization data. Only the
   fields of items 1 to 5 are copied; each response is dropped at once, never logged.
10. **Records.** `bedrock.py` gains `Gateway` and `GatewayTarget` records on `Estate`; a runtime is a
    `BedrockAgent` marked as a runtime, with no model, so the existing mapping builds it. The snapshot schema does not
    change.

## Threat model

New: another service endpoint and six calls; responses whose fields an attacker may influence (a
target name, a description that tries to instruct an agent); a remote MCP server as a source of
untrusted content; and the permissions policy gains `bedrock-agentcore` read calls. The environment
variables of a runtime often hold secrets, and `GetAgentRuntime` returns them, so the identity that
runs the collector can read them even though wardscape drops them. Item 9 and a canary test cover
what is kept. The threat model gets rows for these.

## Decisions

- **Code interpreter and browser tools are out of scope.** They are standalone resources that a
  runtime uses through an SDK call, so AWS records no link to a runtime either, and they are not
  behind a gateway. The `unconfined_code_execution` rule needs their network and file settings;
  mapping them is a separate change with its own spec.
- **CloudFormation shares the records, not the reading.** The runtime, gateway and target records
  are in the shared module, so a template collector can fill them. The types
  `AWS::BedrockAgentCore::Runtime`, `Gateway` and `GatewayTarget` are not read here: their
  properties differ from the API (for example, references to other resources) and need the template
  collector's handling of unresolved values. Until a template collector reads them, `collect
  cloudformation` gives one gap per runtime (`agent/<logical id>`), gateway (`gateway/<logical id>`)
  and target (`tool/<logical id>`), so a template that holds them is never reported as empty.
- **The policy engine gives no approval.** Reading policies would need `GetPolicyEngine` and
  `ListPolicies`, and a permit-all policy would make the engine look like a control. An engine in
  `ENFORCE` mode is recorded for a person to judge.
- **An in-account MCP server is the exception, not the rule.** Any other endpoint is `third_party`,
  even if the same team runs it. A manifest that states `application` conflicts and gives a gap
  that a person reviews; over-reporting a source is the safer error.
- **A missing link is a gap, not a guess.** Linking by account, name or region would produce
  paths that may not exist and hide ones that do.
- **Breaking before 0.2.** The IAM policy gains six actions. An account whose identity lacks them
  gets the gaps of item 7 on its next run.

## Acceptance criteria

- [x] Stubber checks every request and response of the six calls against botocore's service model.
- [x] A stubbed runtime gives an agent with its role identity and the gap of item 2; targets of each
      type give tools with the origin of the table; credential providers give identities.
- [x] A policy engine, or none, changes only the reason of the gap in item 5.
- [x] Unlinked runtimes and gateway tools give the gaps of item 6; a manifest that links them
      closes both gaps and adds the relationship with its approval.
- [x] `AccessDenied` for each of the six calls gives the gap of item 7 and the rest is collected.
- [x] A canary test puts a value in every field that item 9 lists and finds it in no node, edge,
      gap, source or error.
- [x] The README documents the command, the new policy actions and the manifest link. The threat
      model is updated. Golden files are reviewed, not regenerated to pass.
