# Specification: report tools that take calls without authentication

Status: accepted.

## Problem

An AgentCore gateway with the inbound authorizer type `NONE` accepts calls from anyone who can reach
its URL. If one of its tools writes to a business system or sends to an outside recipient, a caller
needs no agent, no prompt and no injected content to make that change. Path search starts at an
untrusted source and needs an agent between the source and the tool
(`graph/paths.py`), so such a tool gives no finding today. The collector reads `authorizerType` but
uses it only in the reasons of gaps ([agentcore-collector.md](agentcore-collector.md), item 5).

The idea comes from the rule `agentcore_gateway_no_auth` of the aws-samples AI-SPM sample. Prowler
has no such check.

## Scope

- A new attribute `Tool.caller_authentication`: whether a call must carry the caller's credentials
  before it reaches the tool, checked outside the tool and the model.
- A new rule `tool_without_caller_authentication`, severity high.
- The AgentCore collector sets the attribute of each gateway tool from the gateway's `authorizerType`.
  A manifest can state it for any tool it describes.
- Mapping to OWASP agentic ASI02 and ASI03, MITRE ATLAS and NIST AI RMF, and an example.

## Out of scope

- Whether the credentials are the right ones: who may call is not read (the JWT claims, the IAM
  policies that allow `InvokeGateway`, resource policies).
- Network reachability: a gateway with `NONE` behind a private endpoint is still reported, and the
  fix list says so. VPC endpoint and resource policy reading is a separate change.
- Gateways of other products.

## Decisions

- **A new rule, not a new kind of untrusted source.** A source in `paths.py` stands for content that
  reaches an agent. Here no agent and no content take part: the weakness is one step, a caller
  reaching a tool. Modelling it as a source would need an invented agent or a path with no agent,
  and would change what every path rule means. A rule over the tool states what it is and leaves
  path search alone. The consequence is that `untrusted_input_to_business_write` is not reported
  for the same tool; the two rules answer different questions.
- **`AUTHENTICATE_ONLY` gives unknown, not pass.** The AWS page "Set up inbound authorization for
  your gateway" says this type makes no authorization decision: any authenticated IAM principal can
  invoke the gateway whatever its permissions, and with `AUTHENTICATE_ONLY` or `NONE`, unless a
  policy engine, an interceptor or the target authorizes, any caller can reach the target. The
  collector does not read interceptors, policies or targets, so it cannot say that anyone is
  excluded, nor that anyone can call. It is not an open gateway ("anyone who reaches the gateway"
  must at least sign a request), so it does not fail. A pass would claim a restriction nobody read,
  so the value stays unknown, with a gap that says so, until a manifest states `true`. Other pages
  read: "Create an AgentCore gateway using the API", "Core concepts for Amazon Bedrock AgentCore
  Gateway" and "Resource control policies for Amazon Bedrock AgentCore", all by web search and not
  confirmed against a real gateway; the wording of the type differs between them.
- **Mapping of `authorizerType`.** `NONE` gives `false`. `CUSTOM_JWT` and `AWS_IAM` give `true`.
  `AUTHENTICATE_ONLY`, a missing value and a value that is not listed give `null` and the gap
  `tool/<key>.caller_authentication`: unknown, never pass.
- **Where the rule applies.** For every tool with a stated value or a gap on `caller_authentication`
  (most tools run inside an agent and have no caller of their own, so a tool with neither gives no
  outcome). Then:
  - a `writes` relationship to a business system or a `sends_to` relationship to an outside
    destination with `false` fails, with `true` passes, and with a gap is unknown;
  - no such relationship, but a gap on `writes` or `sends_to` (the collector cannot say what a
    gateway target does), with `false` or a gap, is unknown: "anyone can call X; whether it writes or
    sends is not known", so an open gateway shows from AWS data alone;
  - no such relationship and no gap, or `true` with no relationship, gives no outcome.
- **Manifest.** `caller_authentication: false` on a tool states the same, with the usual rules for
  a conflict with the collected value (unknown and a gap).
- **Snapshot version.** The attribute is a schema change, so `schema_version` rises and the schemas
  are regenerated, as docs/versioning.md requires below 1.0.

## Acceptance criteria

- [x] A gateway tool with `NONE` that writes (stated by a manifest) fails; with `AWS_IAM` or
      `CUSTOM_JWT` passes; with `AUTHENTICATE_ONLY` or without `authorizerType` is unknown, and
      a manifest stating `true` closes the gap of `AUTHENTICATE_ONLY` and passes.
- [x] A tool that sends to an outside destination fails and passes the same way.
- [x] A collect-only `NONE` gateway tool is unknown; with `AWS_IAM` it gives no outcome; a tool
      with no value and no gap gives no outcome.
- [x] A manifest can state the value; a disagreement with the collected value gives unknown.
- [x] The rule is mapped in the OWASP agentic, MITRE ATLAS and NIST AI RMF files (no OWASP LLM control clearly applies) and shown by the service-desk example.
- [x] Golden files, schemas, README rule list and threat model are reviewed and updated.
