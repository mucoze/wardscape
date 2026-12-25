# Specification: collect Google Vertex AI agents and endpoints from a project

Status: accepted. This is step F of [mcp-delegation-memory.md](mcp-delegation-memory.md).

## Problem

Teams that build on Google Cloud run agents as Vertex AI Agent Engine reasoning engines and serve
models from Vertex AI endpoints. A scan of a Bedrock account or a project directory shows none of
them. Only the project can show which identity an engine runs as, whether it keeps memory, and which
models an endpoint serves.

The first version left five things unread: whether Model Armor screens the prompts of the project,
the MCP servers and tools that Agent Registry lists, the roles that the identities of engines hold,
models that no endpoint serves, and the logging and network settings around them. Sections 10 to 13
of the design close the first four; the last stays out of scope.

## Scope

- A command `wardscape collect vertex --project ID --location LOCATION... [--manifest PATH]` that
  reads the reasoning engines, endpoints and models of one project in one or more locations and
  writes a snapshot. Facts are `observed`.
- In the same run: the Model Armor floor setting of the project, the MCP servers that Agent
  Registry lists in each location, the allow policy of the project with the permissions of its
  roles, and the models of the Model Registry that no endpoint serves.
- An optional dependency on `google-auth` and `requests`, installed with
  `pip install wardscape[gcp]`. Both are imported only by the transport that signs requests.
- Tests that use recorded responses behind a fake transport. No test or CI job calls Google Cloud.
  The fixtures are written from the field names of the public discovery documents of the five APIs
  (`<api>.googleapis.com/$discovery/rest?version=v1` for `aiplatform`, `modelarmor`,
  `agentregistry`, `cloudasset` and `iam`) and from the permissions that Google's IAM reference
  lists for its predefined roles, not recorded from an account.
- A least-privilege custom role in the documentation with seven permissions:
  `aiplatform.reasoningEngines.list`, `aiplatform.endpoints.list`, `aiplatform.models.list`,
  `modelarmor.floorSettings.get`, `agentregistry.mcpServers.list`,
  `cloudasset.assets.listIamPolicy` and `iam.roles.get`. The predefined `roles/aiplatform.viewer`
  is not enough and grants more: it can also query engines and RAG corpora.

## Out of scope

- Several projects in one snapshot. Collect each and scan them separately.
- Validation against more real projects. One read-only run is recorded in
  [CHANGELOG.md](../../CHANGELOG.md).
- VPC Service Controls. Perimeters belong to an access policy of the organization, so a model on a
  public endpoint keeps an unknown `network_exposure`
  ([deployment-settings-collectors.md](deployment-settings-collectors.md)).
- The Cloud Audit Logs configuration of folders and the organization. Data Access logs record who
  called an engine, not the tool calls it made, so they can never make `audit_logging` true. The
  project's own configuration sets `request_logging` of deployed models
  ([deployment-settings-collectors.md](deployment-settings-collectors.md)).
- Model Armor templates. A template protects a call only when the caller names it in that call,
  which is code; only the floor setting, which the project applies to every call, counts (see 10).
- Which agent uses which MCP server. Agent Registry has `bindings` from an agent to a server, but
  Google documents no meaning for them and no service enforces them, so an engine keeps its `tools`
  gap. Registry agents, endpoints, skills and AI applications are not read.
- Allow policies of single Vertex AI resources (endpoints, reasoning engines), IAM deny policies,
  principal access boundaries, the policies of folders and the organization, the members of groups
  and the service accounts that an identity may impersonate (see 12).
- Agent Builder apps, Dialogflow CX, Discovery Engine, sessions, sandboxes and the entries of a
  memory bank. Contents are never read.

## Design

1. **Calls.** All calls are `GET` requests of the `v1` APIs, lists paginated with `pageToken` and
   `nextPageToken`. Vertex AI calls go to `https://<location>-aiplatform.googleapis.com`
   (`aiplatform.googleapis.com` for `global`), the others to the host in the table. The transport
   has no method other than `get`.

   | Resource | Operation | Host | Per |
   |---|---|---|---|
   | reasoning engines | `projects.locations.reasoningEngines.list` | Vertex AI | location |
   | endpoints | `projects.locations.endpoints.list` | Vertex AI | location |
   | models | `projects.locations.models.list` | Vertex AI | location |
   | MCP servers | `projects.locations.mcpServers.list` | `agentregistry.googleapis.com` | location |
   | floor setting | `projects.locations.getFloorSetting`, location `global` | `modelarmor.googleapis.com` | run |
   | allow policy | `assets.list` of the project, `contentType=IAM_POLICY`, `assetTypes=cloudresourcemanager.googleapis.com/Project` | `cloudasset.googleapis.com` | run |
   | role | `roles.get`, `projects.roles.get` or `organizations.roles.get` | `iam.googleapis.com` | role |

2. **Engine to agent.** The key is `<project>/<location>/<engine id>`, the node `agent/<key>`, the
   name `displayName`. The identity is `spec.effectiveIdentity`, else `spec.serviceAccount`, and
   becomes an `identity` node that the agent `runs_as`. The default service agent of the project
   is one identity shared by every engine that sets none, so those engines share one node. An
   identity of type `AGENT_IDENTITY` is named by its resource, which holds the engine id. Without
   either, the gap `agent/<key>.identity`.
3. **What the code decides.** `spec` holds a package or a source archive, not the agent. The tools,
   sub-agents, knowledge, guardrails and the model of an engine are chosen in its code, which is not
   read. Each has a gap, as for an AgentCore runtime: `tools`, `knowledge`, `guardrail`,
   `delegates_to`, `models`, and the usual `users` and `inputs`. These are the names that the path
   rules and a manifest read. `classMethods` are not read.
   The agent has the model placeholder `model/<key>`, as a runtime does. The framework in
   `spec.agentFramework` is not kept.
4. **Memory.** A `contextSpec.memoryBankConfig` becomes `memory/<key>`, an `agent_memory` node, with
   `reads_memory` and `writes_memory` from the engine, because the bank belongs to the engine and
   its code decides the use. `retention_limited` is `true` when `ttlConfig` sets a default or a
   granular time to live, and `false` when it sets none. `scope`, `tenant_isolation`,
   `per_user_authorization` and `separates_untrusted_content` are unknown: the caller chooses the
   scope of each memory. The gaps `agent/<key>.reads_memory` and `agent/<key>.writes_memory` say
   that how the code uses the bank is not read; a manifest that lists the agent's memory closes
   them. A reasoning engine with a bank and no `spec` is a standalone Memory Bank: it becomes the
   `agent_memory` node, with no edge and no agent. No call lists banks other
   than the engine list, so each location has the gap `vertex/<project>/<location>/memoryBanks`.
   Only the presence of the config and of a TTL is read; the generation and embedding models
   and the customization prompts are dropped.
5. **Endpoint to model deployments.** Each `deployedModels[]` entry becomes
   `model/<project>/<location>/<endpoint id>/<deployed id>`, a `model_deployment`, named by the
   `displayName` of its model from the models list, else of the deployed model, else the model id.
   `key_access_enabled` is `false`: online prediction on a Vertex AI endpoint is called with an IAM
   access token, and the API has no shared key setting. `prompt_attack_filter` comes from the floor
   setting (see 10). A `serviceAccount` of the
   deployed model becomes an identity with no edge: no node kind runs a model. Which agent calls
   which endpoint is code or a manifest, so no agent uses these nodes until a manifest says so.
6. **Application.** One `ai_application` node `app/<project>` contains every engine.
7. **What is received but never kept.** Engine and deployed model responses also carry environment
   variables, secret references, descriptions, labels, container images, artifact and BigQuery
   URIs. Only the fields above are copied; each response is dropped at once, never logged.
8. **Failures.** Missing credentials, an unknown project or a response of `401` stop the command
   with exit code 2. A call that fails for one location or one resource kind, such as `403`
   (`PERMISSION_DENIED` or a disabled API) or `404`, becomes a gap with the scope
   `vertex/<project>/<location>/<kind>` that names the operation and the status, never `pass`. If
   no location can be read, the command stops with exit code 2. Messages name the operation and the
   status code, not the message text of Google, which can repeat input. A name of an unexpected
   shape is skipped with a gap. The run reads at most 500 resources of each kind per location; more
   gives a gap. The calls made once per run (10 and 12) never stop it: a failure becomes the gaps
   that those sections name.
9. **Input checks.** `--project` must match the shape of a project id and `--location` that of a
   location (`europe-west4`, `global`); a value of another shape stops the run without being
   repeated.

10. **Model Armor floor setting.** It is read in every run, also when the project has no engine or
    deployed model; an unknown setting then gives the gap `app/<project>.prompt_attack_filter`. Model Armor screens the `generateContent` calls of Gemini models
    in a project when the project's floor setting integrates `AI_PLATFORM`; the integration exists
    only at the project level, and only its `inspectAndBlock` mode blocks a request. The setting is
    read once per run and gives one of three states:

    | State | When |
    |---|---|
    | blocks | `enableFloorSettingEnforcement` is `true`, `integratedServices` holds `AI_PLATFORM`, `aiPlatformFloorSetting.inspectAndBlock` is `true` and `filterConfig.piAndJailbreakFilterSettings.filterEnforcement` is `ENABLED` |
    | does not block | enforcement is `false`, `integratedServices` lacks `AI_PLATFORM`, `inspectAndBlock` is not `true` while `inspectOnly` is `true`, or the prompt injection filter is `DISABLED` |
    | unknown | the call failed, or a field that decides is missing, such as a prompt injection filter that is not set at the project and may be inherited |

    A Vertex AI endpoint has no filter of its own, and Model Armor screens no other call, so the
    floor setting is the only filter that the platform applies to every request. When it does not
    block, every deployed model of the project has `prompt_attack_filter` `false`. When it blocks,
    a deployed model stays unknown with a gap: the floor setting covers only Gemini models, and
    which model a deployment serves is not decided from its record. The model placeholder of an
    engine always stays unknown with a gap, because the code of the engine chooses its model and
    may call it in another project. Each gap names the state, not a value from the response. Only
    the four fields of the table are read; filter settings for other harms, Sensitive Data
    Protection templates and the MCP server setting are dropped.

11. **Agent Registry MCP servers.** Each `mcpServers[]` entry of a location becomes an `mcp_server`
    node `mcp/<project>/<location>/<server id>`, provenance `declared`, named by `displayName`, else
    the id. Its `transport` is `remote` when it has an `interfaces[]` entry, because the registry
    lists servers that agents reach by URL. `origin`, `version_pinned` and `caller_authentication`
    stay unknown, as for configuration files ([mcp-framework-collector.md](mcp-framework-collector.md)):
    a remote server can be the team's own or another party's. Each `tools[]` entry becomes a `tool`
    node `tool/<project>/<location>/<server id>/<name>` that the server `provides`, provenance
    `declared`, because the publisher of the server states its tools and their annotations. The
    registry does not list what a tool reads, writes or sends, so the server has one gap
    `mcp/<key>.tool_effects`, which the graph reads as `reads`, `writes` and `sends_to` gaps of each
    of its tools. Its
    `effect` follows the MCP annotation hints, with the defaults of the MCP specification:

    | Annotations | `effect` |
    |---|---|
    | none | unknown |
    | `readOnlyHint` `true` | `read` |
    | `readOnlyHint` not `true`, `destructiveHint` `false` | `write` |
    | `readOnlyHint` not `true`, `destructiveHint` not `false` | `irreversible` |

    A hint is the server's claim, so a manifest that states another effect makes it unknown with
    a gap. Two tools of one server whose names give the same id are kept apart by `-2`, `-3`. A
    tool has the gaps `reads`, `writes` and `sends_to`; a server with no tools listed has the gap
    `provides`. Descriptions, `_meta`, interface URLs, attributes and the A2A card are never
    kept. No engine is linked to a server (see Out of scope).

12. **Allow policy and roles.** The allow policy of the project is read once per run, with its
    `ancestors`, when the run collects an identity or a deployed model; its `auditConfigs` set
    `request_logging` ([deployment-settings-collectors.md](deployment-settings-collectors.md)). Every role that a binding names for a collected identity is read once per run, at
    most 100 roles; only its `includedPermissions` are kept, and title and description are dropped.
    A binding applies to an identity when a member is `serviceAccount:<email>` of a service account,
    `principal://<identity>` of an agent identity, `allUsers` or `allAuthenticatedUsers`. The
    targets are the model nodes of endpoints (`aiplatform.endpoints.*`) and of models without an
    endpoint (`aiplatform.models.*`); the model placeholder of an engine is not a target, because
    the model it stands for is not known, as for an AgentCore runtime
    ([iam-policies.md](iam-policies.md)). The level on a target is the highest of these:

    | Permission | Endpoint model | Model without endpoint |
    |---|---|---|
    | `get`, `list`, `predict`, `explain`, `getIamPolicy`, `fetchPublisherModelConfig`, `export` of its kind | `read` | `read` |
    | `update`, `deploy`, `undeploy`, `delete`, `upload` of its kind | `write` | `write` |
    | `setIamPolicy` of its kind, `resourcemanager.projects.setIamPolicy` | `admin` | `admin` |
    | `create`, `setPublisherModelConfig` | none | none |

    Each identity of an engine or a deployed model gets `has_role_on` with the highest level that
    its bindings give on every target; a binding that gives none adds nothing. These give the gap
    `identity/<name>.roles`, so `identity_with_excess_access` can fail but never pass on them:

    - the project has a folder or an organization among its ancestors, whose grants are not read;
    - a target is the model of an endpoint, because an endpoint can have an allow policy of its own
      that adds access, and it is not read (models have none);
    - a binding that names a `group:`, `domain:` or `principalSet://` member, which may include the
      identity, or a binding with a `condition`;
    - a role that could not be read, has an unexpected name or is over the limit, or holds a
      permission of the two kinds that the table does not list;
    - a failed `assets.list` call, which also gives no relationship.

    Policies, conditions and member lists are dropped once evaluated; gaps hold fixed reasons.

13. **Models without an endpoint.** A model of the models list whose `deployedModels` is empty and
    that no endpoint deployment names becomes `model/<project>/<location>/<model id>`, a
    `model_deployment` named by its `displayName`, with `key_access_enabled` `false`. No agent uses
    it and no request reaches it, so it has no `prompt_attack_filter` gap. It shows in a bill of
    materials and as a target of roles.

## Threat model

New input: responses from the Vertex AI, Agent Registry, Model Armor, Cloud Asset and IAM APIs,
which anyone who can edit a resource can shape. A registered MCP server's publisher controls its
tool names and hints. Every name passes through the same checks as other collectors: ids are
limited to a safe alphabet, names are escaped on output, and no value from a response appears in an
error. A role name from a policy must match the shape of a predefined, project or organization role
before it becomes part of a request path, and a role id may not start with a period, so no
segment of the path can be `.` or `..`. The transport only issues `GET`, so a bug in the
collector cannot change the project. The threat model is updated.

## Acceptance criteria

- [x] `collect vertex` exists and states that it needs `wardscape[gcp]`.
- [x] Engines, endpoints, deployed models, identities and memory map as above, tested with
      fixtures built from the API schema.
- [x] A canary placed in every dropped field never appears in the snapshot, an error or a gap.
- [x] A denied or failed call gives a gap or exit code 2 as above, never an empty list that reads
      as none.
- [x] Nothing in the tests contacts Google Cloud, and `google-auth` stays an extra.
- [x] A floor setting that does not block makes deployed models fail; one that blocks or cannot be
      read leaves them unknown with a gap.
- [x] Registry MCP servers provide declared tools whose effect follows the MCP hints.
- [x] Project grants give `has_role_on` with a level; an inherited, group, conditional or unread
      grant gives a `roles` gap, never a pass.
- [x] Models without an endpoint become model nodes.
- [x] Every new call is a `GET`, and a canary in every dropped field of the new responses never
      appears in the snapshot, an error or a gap.
