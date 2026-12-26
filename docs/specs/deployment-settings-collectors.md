# Specification: network exposure, request logging and threat protection outside Azure

Status: accepted. It sets the three `model_deployment` attributes of
[azure-foundry-collector.md](azure-foundry-collector.md) (section 14), which the rules of
[deployment-exposure-rules.md](deployment-exposure-rules.md) read, from the other collectors.

## Problem

Only the Azure collector and manifests state `network_exposure`, `request_logging` and
`threat_protection`. Every deployment that `collect bedrock`, `collect vertex` or
`collect cloudformation` writes gets `unknown` from the three rules, although some of the answers are
in the settings these collectors can read: Bedrock model invocation logging, which the Bedrock
collector already reads, GuardDuty AI Protection, the private endpoint settings of a Vertex AI
endpoint and the audit configuration of a Google Cloud project.

## Scope

- `collect bedrock` sets `request_logging` and `threat_protection` of the model of each Bedrock
  agent, and reads `ListDetectors` and `GetDetector` of GuardDuty once per region that holds a
  Bedrock agent. The IAM actions are `guardduty:ListDetectors` and `guardduty:GetDetector`.
- `collect cloudformation` sets `threat_protection` from an `AWS::GuardDuty::Detector` of the
  template.
- `collect vertex` sets `network_exposure` and `request_logging` of each model deployed on an
  endpoint, the VPC Service Controls perimeters of the organization and the audit configuration of
  the project, its folders and its organization. The allow policy of the project is read in every
  run; the perimeters and the audit configuration of ancestors are read when the project has an
  organization above it ([vertex-collector.md](vertex-collector.md), sections 12, 14 and 15).
- A gap that names the reason for each of the three attributes that stays unknown on a Bedrock
  agent's model or a Vertex AI deployed model.

## Out of scope

- `network_exposure` of Bedrock models. Bedrock has no network setting for a model: its endpoints
  accept requests from any address unless conditions such as `aws:SourceVpce` or `aws:SourceIp` in
  IAM and organization policies refuse them, and those policies are not read for every caller.
- AgentCore runtimes, and the agents behind harnesses. A runtime's code chooses its model and the
  service that serves it, which may not be Bedrock, and `InvokeHarness` callers can replace a
  harness's model for each call. Their model placeholders keep all three unknown; the agent's
  `models` gap says why.
- `threat_protection` of Vertex AI models. Threat detection for Vertex AI is part of Security
  Command Center, whose services and modules are set in the organization and are not read.
- Dry-run perimeters, perimeter bridges and ingress policies of VPC Service Controls, which stay
  unknown ([vertex-collector.md](vertex-collector.md#out-of-scope)).
- The model placeholders of reasoning engines and models without an endpoint. An engine's code
  chooses its model, and a model without an endpoint serves no online request.
- `request_logging` from CloudFormation. Model invocation logging has no resource type; templates
  set it through a custom resource whose code is not read.
- Whether a log destination exists or keeps logs long enough; the content of any log.

## Design

1. **Bedrock request logging.** The model of an agent takes `request_logging` from the region's
   model invocation logging, read by [aws-logging.md](aws-logging.md): true when it delivers text to
   CloudWatch Logs or S3, false when it has no configuration, no destination or text delivery off
   (AWS logs a model only for the modalities that are turned on, and agents call text models),
   unknown with the gap `model/<key>.request_logging` and the reason of the model logging when the
   call fails or the response does not say.
2. **Bedrock threat protection.** GuardDuty AI Protection analyzes Bedrock and AgentCore data events
   and the management events of model calls, and raises findings on anomalous model invocations,
   cost harvesting and prompt injection. In the region of an agent:
   - `ListDetectors` lists no detector: false. GuardDuty is off in the region.
   - One detector: `GetDetector`. `status` `DISABLED` gives false. `status` `ENABLED` gives true
     when `features` lists `AI_PROTECTION` with `status` `ENABLED`, false when it lists it
     `DISABLED`, and unknown when it does not list it, because GuardDuty leaves out features that a
     region does not offer.
   - Anything else is unknown: more than one detector id or a next page, a status or feature of
     another value or shape, a call that fails or an endpoint that cannot be reached. A failed call
     also gives the gap `region/<region>.threat_detection` with `<Operation> failed: <code>`.

   Unknown gives the gap `model/<key>.threat_protection`. Only the status fields are read; the
   detector id is sent back in `GetDetector` and kept nowhere, and the service role, tags and
   other features are dropped.
3. **Bedrock network exposure.** Every Bedrock agent's model has the gap
   `model/<key>.network_exposure` with the reason of the first out-of-scope item, from the account and
   from a template.
4. **CloudFormation.** A template is deployed to one account and region, and that region has one
   GuardDuty detector, so a detector in the template sets `threat_protection` of every agent's model
   in it:
   - `Enable` false gives false. `Enable` true gives true or false from the `Features` entry named
     `AI_PROTECTION` as in 2, and unknown when no entry names it, because AWS does not say which
     features a new detector turns on.
   - No detector gives unknown with the reason that the account's detector decides and
     `collect bedrock` reads it. A detector with a `Condition`, an intrinsic function in `Enable` or
     in the entry, more than one detector, or a value of another shape gives unknown. A detector of
     unexpected shape never fails the template.

   `request_logging` is unknown with the gap of the out-of-scope item.
5. **Vertex AI network exposure.** A deployed model takes it from its endpoint: `private` when
   `privateServiceConnectConfig.enablePrivateServiceConnect` or the older `enablePrivateServiceConnect`
   is true, or `network` names a peered network. Google documents that requests reach such an
   endpoint only from the allowed projects' networks or the peered network. Otherwise the endpoint is
   public, and its exposure comes from the VPC Service Controls perimeters of the organization,
   read as in [vertex-collector.md](vertex-collector.md), section 14: `restricted` when an
   enforced regular perimeter holds the project and restricts `aiplatform.googleapis.com` with no
   ingress policy and only IP-range access levels, `public` when no enforced perimeter restricts
   it or the project has no organization above it, and unknown with a gap that names the reason
   otherwise (a dedicated public endpoint, which VPC Service Controls does not support, in a
   perimeter that would restrict it, a dry-run perimeter, a bridge, an ingress policy, another access-level condition, a
   call that failed, anything not understood). A field of another type gives unknown. Only whether
   these fields are set is read; network names and allowed projects are dropped.
6. **Vertex AI request logging.** Data Access (`DATA_READ`) audit logs record each prediction call,
   such as `endpoints.predict` and `endpoints.generateContent`, with its time, method and status. The
   project's allow policy carries its `auditConfigs`. For a model on a public endpoint:
   - The audit configuration of the project, its folders and its organization, combined as Google
     does ([vertex-collector.md](vertex-collector.md), section 15), turns on `DATA_READ` for
     `aiplatform.googleapis.com` or `allServices` at some level and lists no exempted member at
     any level: true. A lower level cannot turn off what a higher one enables.
   - Any level lists an exempted member: unknown.
   - No level turns it on: false, if every level was read and neither the deployed model's
     `enableAccessLogging` nor the endpoint's `predictRequestResponseLoggingConfig.enabled` is
     true; unknown otherwise, because Google does not say that access logs or the sampled BigQuery
     log record the outcome of every request.
   - A level that could not be read or was not returned, or `auditConfigs` of another shape:
     unknown.

   A model on a private endpoint is unknown, because Google does not say whether Data Access audit
   logs record requests that reach a private endpoint. Unknown gives the gap
   `model/<key>.request_logging`. Members, log destinations and BigQuery tables are dropped.
7. **Vertex AI threat protection.** Unknown with the gap of the out-of-scope item on each deployed
   model.

## Threat model

GuardDuty answers name a detector id, a service role and tags; Vertex AI endpoints name networks,
allowed projects and BigQuery tables; audit configurations name exempted members. None is kept: only
status values and whether fields are set are read. A value that looks safer than the setting is
would let a rule pass, so a denied call, a missing feature, an ancestor that may change the answer
and every value not understood give unknown, never true or `private`.
[The threat model](../threat-model/README.md) gains a row.

## Acceptance criteria

- [x] Stubber tests of the Bedrock agent's model for each case of 1 and 2, including a denied call,
      an unreachable GuardDuty endpoint and a region without a Bedrock agent, which reads no
      detector.
- [x] Template tests for each case of 4, including a detector that does not fail the template.
- [x] Vertex AI tests for each case of 5 and 6, and that the policy is read without an identity.
- [x] Vertex AI tests for `restricted`, `public` and each unknown case of 5, and for ancestors
      that enable, exempt, do not configure or cannot be read in 6.
- [x] No detector id, network name, allowed project, exempted member or BigQuery table reaches the
      snapshot, an error or a gap.
- [x] No perimeter, policy or access-level name, resource, IP range or member of the new reads
      reaches the snapshot, an error or a gap.
- [x] README (policy and meaning), threat model and the collector specifications are
      updated; golden files are reviewed, not regenerated to pass.
