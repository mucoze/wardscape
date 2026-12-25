# Specification: collect Amazon Bedrock agents from an AWS account

Status: accepted.

## Problem

The CloudFormation collector reads what a team intends to deploy. It cannot see agents created in
the console or by other tools, a template that differs from the deployed stack, or the version of
an agent that its aliases actually serve. Only the account can show those. This is the first
collector that reads a live environment, so it is also the first that uses the network and
credentials.

## Scope

- A command `wardscape collect bedrock --region REGION... [--profile NAME] [--manifest PATH]` that
  reads the Bedrock agents and knowledge bases of one or more regions and writes a snapshot.
- The records and mapping of the CloudFormation collector (`collectors/bedrock.py`), filled from
  the Bedrock and Lambda APIs. Facts are `observed`.
- An optional dependency on boto3, installed with `pip install wardscape[aws]`.
- Tests that use botocore's `Stubber` and recorded responses. No test or CI job calls AWS.
- A least-privilege IAM policy in the documentation.

## Out of scope

- Several accounts in one snapshot. Collect each and scan them separately. Several regions of one
  account are collected by [aws-regions.md](aws-regions.md), which also changes keys to carry the
  region; the keys named below are the ones before that change.
- IAM policy analysis (`has_role_on`). It is added by [iam-policies.md](iam-policies.md).
- Merging a template snapshot with an account snapshot, and reporting drift between them.
- Bedrock Flows and prompt management. AgentCore is read by
  [agentcore-collector.md](agentcore-collector.md), logging by [aws-logging.md](aws-logging.md) and
  the settings of model deployments by
  [deployment-settings-collectors.md](deployment-settings-collectors.md).
- Validation against a real account. That is the exit criterion of stage 3 and needs an account.

## Design

1. **Calls.** All calls are read-only and paginated with `nextToken`:

   | Service | Operations |
   |---|---|
   | `bedrock-agent` | `ListAgents`, `GetAgent`, `ListAgentAliases`, `GetAgentVersion`, `ListAgentActionGroups`, `GetAgentActionGroup`, `ListAgentKnowledgeBases`, `ListKnowledgeBases`, `ListDataSources`, `GetDataSource` |
   | `bedrock` | `GetGuardrail` |
   | `lambda` | `GetFunctionConfiguration`, for the function of an action group; `GetPolicy`, `ListAliases` and `ListVersionsByFunction` for its function policies when roles are read ([iam-policies.md](iam-policies.md), section 9) |

2. **Which version of an agent.** Aliases route traffic to versions. The collector reads the newest
   version that an alias other than the test alias routes to, and DRAFT if no such alias exists.
   If aliases route to more than one version, the gap `agent/<id>.versions` says that only the
   newest was collected. The key of an agent is its `agentId`, so a manifest keeps matching after a
   new version.
3. **Mapping.** The API fields map to the existing records: `agentResourceRoleArn`,
   `foundationModel`, `guardrailConfiguration`, `agentCollaboration` (any value but `DISABLED`
   means collaborators), `memoryConfiguration.enabledMemoryTypes` (session summaries as the
   template collector maps them), `actionGroupExecutor` (`lambda`, `customControl`),
   `functionSchema.functions[].requireConfirmation`, `parentActionSignature`, `knowledgeBaseState`,
   `dataSourceConfiguration` (`type`, `s3Configuration.bucketArn`,
   `webConfiguration.sourceConfiguration.urlConfiguration.seedUrls[].url`) and the guardrail's
   `contentPolicy.filters[]` (`type`, `inputStrength`, `inputEnabled`, `inputAction`). Keys are AWS
   ids: `agentId`, `knowledgeBaseId`, `dataSourceId`. A tool is `tool/<agentId>/<actionGroupName>`.
   The role of a function comes from `Role` in its configuration. Every knowledge base of the region
   is collected, also one that no agent uses; its name comes from `ListKnowledgeBases`.
   A data source of a managed knowledge base has the type `MANAGED_KNOWLEDGE_BASE_CONNECTOR` and
   names its connector in `managedKnowledgeBaseConnectorConfiguration.connectorParameters.type`. It
   maps like the classic type of the same kind: `WEB` or `WEB_CRAWLER` like `WEB`, with the hosts of
   `connectionConfiguration.seedUrls[]` and `siteMapUrls[]`; `S3` like `S3`, with the bucket ARN
   built from `connectionConfiguration.bucketName`; `CONFLUENCE`, `SHAREPOINT` and `SALESFORCE` like
   their classic types; `ONEDRIVE` and `GOOGLEDRIVE` or `GOOGLE_DRIVE` like those, as an input whose
   trust is unknown. Any other connector, such as `BOX`, `ZENDESK` or `CUSTOM`, gives the gap of a
   type that is not collected.
4. **Signatures.** The API knows more built-in action groups than the template reference:
   `ANTHROPIC.Bash` and `ANTHROPIC.Computer` become tools with `code_execution`;
   `ANTHROPIC.TextEditor` becomes a tool with `write`; `AMAZON.UserInput` adds nothing. Any other
   signature gives a tool with an unknown effect and the gap `tool/<id>.effect`. The CloudFormation
   collector gets the same rule, because the mapping is shared.
5. **What is received but never kept.** `GetAgent` and `GetAgentVersion` return instructions,
   and `GetAgentActionGroup` returns API schemas and descriptions. The collector copies only the fields above into records and drops
   each response at once. It never logs responses and does not enable botocore debug logging.
6. **Failures.** Missing credentials, an unknown region or an unknown profile stop the command with
   exit code 2. A call that fails for one resource, such as `AccessDeniedException` or a Lambda
   function in another account, becomes a gap on that resource with a reason that names the
   operation, never `pass`. The gap has the scope that the mapping would use, so its reason
   replaces the generic one. Throttling uses botocore's standard retry mode. Error messages give the
   operation and the error code, not the message text of AWS, which can repeat input.
7. **Credentials** come from boto3's default chain or the named profile. The tool never stores,
   prints or passes them on. The snapshot `source` is `bedrock:<region>`; account ids appear in no
   name.
8. **Dependency.** boto3 is imported only by this collector. Without the extra, the command exits
   with 2 and says how to install it. The engine stays free of cloud SDKs. ADR 0006 records this.

## Threat model

New: network access to AWS endpoints, use of credentials, and responses from an account that an
attacker may partly control, for example through the name of an agent. The threat model gains rows
for: credential exposure (default chain only, nothing stored or logged), excessive permissions
(the documented read-only policy), sensitive content in responses (item 5 and a test with canary
values in every dropped field), hostile names (escaped by the reports, as for templates), partial
reads that look complete (gaps), and very large accounts (a limit on resources per run, beyond
which the rest becomes a gap).

## Decisions

- The newest version behind an alias other than the test alias is collected, and DRAFT if there is
  none. Collecting every served version as its own agent would change keys with each release.
- `ANTHROPIC.TextEditor` is `write`: it changes files but does not run them.
- Connectors of managed knowledge bases are read, because since September 30, 2026 new web
  crawler, Confluence, SharePoint and Salesforce data sources can be created only there. The AWS
  guide spells two connectors two ways (`WEB` and `WEB_CRAWLER`, `GOOGLEDRIVE` and
  `GOOGLE_DRIVE`), so both spellings are read.

## Acceptance criteria

- [x] With stubbed responses for the example application, the account collector gives the same
      resources, relationships and gaps as the template collector, except for keys, provenance
      and the source.
- [x] Stubber checks every request and response against botocore's service model; field names
      that the documentation did not confirm (`requireConfirmation`) are verified this way.
- [x] Each failure in item 6 has a test. Canary values in every dropped field appear neither in
      the snapshot nor in errors.
- [x] Each signature in item 4 has a test, for both collectors.
- [x] Without boto3 installed, the command exits with 2 and the other commands work.
- [x] The README documents the command and the IAM policy. The threat model, ADR 0006 and the
      roadmap are updated. The license check accepts boto3 (Apache-2.0).
