# Specification: collect Amazon Bedrock resources from CloudFormation templates

Status: accepted.

## Problem

Today a person must describe every agent, tool and knowledge source by hand in `wardscape.yaml`.
The description can be incomplete or out of date, and nothing compares it with the configuration
that is actually deployed.

Teams that run Bedrock agents usually deploy them with CloudFormation, directly or through the AWS
CDK. The template already states much of what the rules need: which model an agent uses, which
role it runs as, which tools it can call and whether a person must confirm them, which knowledge
bases it reads, where their content comes from and whether a guardrail filters prompt attacks.
Reading the template removes manual work, and it needs no cloud account.

## Scope

- A collector that reads one CloudFormation template, in JSON or YAML, and writes a snapshot. A
  template that the CDK synthesizes (`cdk.out/*.template.json`) is a JSON template.
- The resource types `AWS::Bedrock::Agent`, `AWS::Bedrock::KnowledgeBase`,
  `AWS::Bedrock::DataSource` and `AWS::Bedrock::Guardrail`, and the role of an
  `AWS::Lambda::Function` that an action group calls.
- A command `wardscape collect cloudformation TEMPLATE --output SNAPSHOT`. `wardscape scan` reads the
  result like any other snapshot.

## Out of scope

- Merging the snapshot with `wardscape.yaml`. That is the next specification. This one fixes the node
  ids so that the merge can match resources.
- Permissions in IAM policies (`has_role_on`). They are added by [iam-policies.md](iam-policies.md).
- Terraform, AWS SAM transforms, macros and nested stacks.
- MCP client configurations. They describe tools on a developer machine, not the deployed
  application.
- Reading live AWS accounts. Stage 3 adds that and reuses the mapping below.
- New node or relationship types. The snapshot schema stays 0.5.

## Design

1. **Input.** A template file of at most 5 MB. JSON rejects duplicate keys. YAML uses the safe loader
   of the manifest: no aliases, no duplicate keys, plain types only. The short forms of the
   intrinsic functions (`!Ref`, `!GetAtt`, `!Sub` and the other `Fn::` tags) become their long JSON
   form. Any other tag is an error. A template with `Transform` gives one gap for the whole template,
   because the deployed resources can differ.
2. **Allowlist.** The collector reads only the properties named in the table below. It never reads
   `Instruction`, `PromptOverrideConfiguration`, `CollaborationInstruction`, descriptions, blocked
   messages, `Parameters` and their defaults, Lambda code or environment variables. Error messages
   give the logical id and the property, never a value. Names are untrusted text, and the reports
   escape them as they do for manifests.
3. **Mapping.** Node ids are `<prefix>/<logical id>`. Names come from the name property when it is a
   literal string, otherwise from the logical id.

   | Template | Snapshot |
   |---|---|
   | The template | One `ai_application` that `contains` every agent |
   | `Agent` | `agent` |
   | `Agent.FoundationModel` | One `model_deployment` per agent, `model/<logical id of the agent>`, with `uses_model`. Its name is the model id and the agent name |
   | `Agent.GuardrailConfiguration` | `prompt_attack_filter` of that model deployment: `true` if the guardrail in the template has a `PROMPT_ATTACK` filter whose `InputStrength` is not `NONE` and whose input is neither disabled nor set to action `NONE`; `false` if the agent has no guardrail or the filter is missing; unknown if the guardrail is outside the template |
   | `Agent.AgentResourceRoleArn` | `identity` with `runs_as`. The name is the role name, without the account id |
   | `ActionGroups[]` whose `ActionGroupState` is not `DISABLED` | One `tool` per action group, with `can_invoke`. AWS documents no default for the state, so a group without one counts as enabled. `ParentActionGroupSignature: AMAZON.UserInput` adds nothing |
   | `ParentActionGroupSignature: AMAZON.CodeInterpreter` | A `tool` with `effect: code_execution`. Its file and network access stay unknown: documented AWS behaviour is not an observation |
   | `FunctionSchema.Functions[].RequireConfirmation` | `approval` of `can_invoke`: `human` if every function is `ENABLED`, `some_calls` if some are, `none` if none are. Bedrock enforces the confirmation outside the model; the README states that an application which confirms automatically defeats it. Unknown for `ApiSchema`, whose `x-requireConfirmation` lives in the OpenAPI document, and for `CustomControl: RETURN_CONTROL` |
   | `ActionGroupExecutor.Lambda` that refers to a function in the template | `runs_as` from the tool to the identity of the function's `Role`. A function outside the template, an unresolved role and `RETURN_CONTROL` give the gap `identity`, because the tool does not run as the agent |
   | `Agent.KnowledgeBases[]` whose state is not `DISABLED` | `retrieves_from` to a `knowledge_source` |
   | `Agent.MemoryConfiguration.EnabledMemoryTypes` with `SESSION_SUMMARY` | One `agent_memory` per agent, `memory/<logical id of the agent>`, named after the agent, that the agent `reads_memory` and `writes_memory`: Bedrock writes a summary of each session and loads it into later sessions with the same `memoryId`. `retention_limited` is `true`, because Bedrock deletes summaries after at most 365 days. `scope` stays unknown with the gap `memory/<logical id>.scope`, because the application chooses the `memoryId` of each call. Only the types are read; `StorageDays` and `SessionSummaryConfiguration` are not needed. An agent without `MemoryConfiguration` keeps nothing between sessions and gets neither memory nor a gap |
   | `DataSource` with `Type: WEB` | An `external_input` with `trust: untrusted`, named by the hosts of its seed URLs, that the knowledge source `ingests` |
   | `DataSource` with `Type: S3` | A `data_store` that the knowledge source `ingests` |
   | `DataSource` with `CONFLUENCE`, `SHAREPOINT` or `SALESFORCE` | An `external_input` whose trust is unknown |
   | `DataSource` with `MANAGED_KNOWLEDGE_BASE_CONNECTOR` | Mapped by `ManagedKnowledgeBaseConnectorConfiguration.ConnectorParameters.type`, as the account collector maps it ([bedrock-api-collector.md](bedrock-api-collector.md)): `WEB` or `WEB_CRAWLER` like `WEB`, named by the hosts of `connectionConfiguration.seedUrls[]` and `siteMapUrls[]`; `S3` like `S3`, with the bucket from `connectionConfiguration.bucketName`; `CONFLUENCE`, `SHAREPOINT`, `SALESFORCE`, `ONEDRIVE` and `GOOGLEDRIVE` or `GOOGLE_DRIVE` as an `external_input` whose trust is unknown. `ConnectorParameters` is free JSON that CloudFormation passes to the API unchanged, so only the API's camelCase keys are read. A literal bucket name gives the ARN `arn:${Partition}:s3:::<name>` with the partition left open, as for a bucket of the template; `Ref` to a bucket of the template names that bucket |

4. **What the template cannot show becomes a gap**, in the form of the manifest
   (`agent/<logical id>.users: not stated in the Bedrock configuration`):
   - for each agent: `users` and `inputs` (who can call it and what it reads directly), and
     `delegates_to` if it has `AgentCollaborators`, because the collaborators are not read
   - for each agent whose `MemoryConfiguration`, or its `EnabledMemoryTypes`, is set at deployment or
     left out: `reads_memory` and `writes_memory`, with the reason of an unresolved reference; for a
     memory type other than `SESSION_SUMMARY`: the same gaps, because the type is not mapped
   - for each identity: `roles`
   - for each tool: `reads`, `writes` and `sends_to`
   - for each reference that cannot be resolved inside the template: a parameter, `Fn::ImportValue`,
     `Fn::Sub` or an id of a resource in another stack. The attribute stays unknown; a resource
     referred to by id becomes a node with that id as its name
   - for each data source of type `CUSTOM` or another type not in the table, and for each managed
     connector that is not mapped (such as `BOX`, `ZENDESK` or `CUSTOM`) or has no `type`. A
     connector `type` that is set at deployment gives the gap of an unresolved reference
   - for each `AWS::BedrockAgentCore::Runtime`, `Gateway` and `GatewayTarget`: one gap for the whole
     resource, `agent/`, `gateway/` or `tool/` and its logical id, because the collector does not
     read these types (see [agentcore-collector.md](agentcore-collector.md#decisions)). A manifest
     entry with the same id adds the resource but does not close the gap

   Attributes that a template does not state stay unknown: `audit_logging`, `key_access_enabled`,
   `tenant_isolation`, `per_user_authorization` and `separates_untrusted_content`.
5. **Provenance is `declared`.** A template states what should be deployed, not what was observed.
   `observed` stays for live reads in stage 3. The snapshot `source` is `cloudformation:<file name>`.
6. **Reuse.** The parser turns each resource into a small typed record. The mapping reads only those
   records, so the stage 3 collector can fill the same records from the Bedrock API.

## Threat model

The template is a new input and may come from an untrusted pull request. The threat model gains
rows for: secrets in templates (the allowlist, and a test with canary values), YAML tags and
aliases (rejected), very large files (the size limit) and a template that hides a resource behind a
transform or a condition (a gap for a transform; a resource with a `Condition` is collected as if
it existed). The collector reads one file and uses no network.

## Sources

The property names and values were checked on 2026-12-21 in the AWS CloudFormation Template
Reference for `AWS::Bedrock::Agent`, `KnowledgeBase`, `DataSource` and `Guardrail`, and in the
Bedrock user guide page on action group OpenAPI schemas. `ManagedKnowledgeBaseConnectorConfiguration`
was checked on 2026-12-22: the template reference gives `ConnectorParameters` the type `Json` and
refers to the user guide page "Connect a data source" of managed knowledge bases, whose connector
parameters use the camelCase keys of the API. No AWS page shows a template example of them.
`MemoryConfiguration` was checked on 2026-12-24 in the template reference and in the user guide
pages "Retain conversational context across multiple sessions using memory" and "Enable agent
memory": `SESSION_SUMMARY` is the only type, the API requires the types, a summary is stored for the
`memoryId` of the call, and summaries are kept for 1 to 365 days, 30 by default.

## Acceptance criteria

- [x] A fictional Bedrock version of the example application, in YAML and in CDK-style JSON,
      produces the same snapshot. A golden file holds it.
- [x] Each row of the mapping table and each gap in item 4 has a test.
- [x] Canary values in every property that the allowlist excludes appear neither in the snapshot nor
      in any error message.
- [x] Duplicate keys, aliases, unknown tags and files over the size limit are rejected with an error
      that names no value.
- [x] `wardscape scan` on the collected snapshot evaluates `untrusted_content_not_separated` for the
      knowledge source that ingests the web data source, fails `model_without_prompt_attack_filter`
      for an agent without a guardrail, and exits with 1 under `--fail-on-unknown` because of the
      gaps. The path rules need the effects of tools, so they report a full path only after the
      merge with a manifest.
- [x] The snapshot schema does not change. The threat model, the README and `docs/roadmap.md` are
      updated.
