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
of the design close the first four; sections 14 and 15 close the last, for projects in an
organization.

## Scope

- A command `wardscape collect vertex --project ID --location LOCATION... [--manifest PATH]` that
  reads the reasoning engines, endpoints and models of one project in one or more locations and
  writes a snapshot. Facts are `observed`.
- In the same run: the Model Armor floor setting of the project, the MCP servers that Agent
  Registry lists in each location, the allow policy of the project with the permissions of its
  roles, and the models of the Model Registry that no endpoint serves.
- In the same run, when the ancestors of the project name an organization: the VPC Service Controls
  perimeters of the organization and the audit configuration of the folders and the organization
  above the project (14 and 15). Both are read also when the project has no deployed model.
- An optional dependency on `google-auth` and `requests`, installed with
  `pip install wardscape[gcp]`. Both are imported only by the transport that signs requests.
- Tests that use recorded responses behind a fake transport. No test or CI job calls Google Cloud.
  The fixtures are written from the field names of the public discovery documents of the five APIs
  (`<api>.googleapis.com/$discovery/rest?version=v1` for `aiplatform`, `modelarmor`,
  `agentregistry`, `cloudasset`, `iam` and `accesscontextmanager`) and from the permissions that Google's IAM reference
  lists for its predefined roles, not recorded from an account.
- A least-privilege custom role in the documentation with seven permissions:
  `aiplatform.reasoningEngines.list`, `aiplatform.endpoints.list`, `aiplatform.models.list`,
  `modelarmor.floorSettings.get`, `agentregistry.mcpServers.list`,
  `cloudasset.assets.listIamPolicy` and `iam.roles.get`; a second role at the organization adds
  `accesscontextmanager.policies.list`, `accesscontextmanager.servicePerimeters.list`,
  `accesscontextmanager.accessLevels.list` and `cloudasset.assets.exportIamPolicy`, which
  `batchGetAssetsHistory` needs for the content type `IAM_POLICY`, for the reads of 14 and 15. The predefined `roles/aiplatform.viewer`
  is not enough and grants more: it can also query engines and RAG corpora.

## Out of scope

- Several projects in one snapshot. Collect each and scan them separately.
- Validation against more real projects. One read-only run is recorded in
  [CHANGELOG.md](../../CHANGELOG.md).
- Data Access logs record who called an engine, not the tool calls it made, so they can never make
  `audit_logging` true. They set only `request_logging` of deployed models (15).
- Dry-run perimeters, perimeter bridges, ingress policies, access levels that are not IP ranges,
  `lookupConfiguredServicePerimeter` and the traffic that a perimeter allows out of the project:
  a model behind any of them keeps an unknown `network_exposure` (14).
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
   | access policies | `accessPolicies.list`, `parent=organizations/<id>` | `accesscontextmanager.googleapis.com` | run, only with an organization |
   | service perimeters | `accessPolicies.servicePerimeters.list` | `accesscontextmanager.googleapis.com` | policy |
   | access levels | `accessPolicies.accessLevels.list`, only for the policy of the perimeter that holds the project and names levels | `accesscontextmanager.googleapis.com` | run |
   | ancestor audit configuration | `batchGetAssetsHistory`, `contentType=IAM_POLICY`, one `assetNames` value, no time window (the current state) | `cloudasset.googleapis.com` | folder or organization above the project |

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
   `vertex/<project>/<location>/<kind>` that names the operation and the status, never `pass`.
   Google answers `403 PERMISSION_DENIED` for a missing permission and for an API that is turned
   off in the project alike, so the gap also names the reason of the `ErrorInfo` in the answer
   when it has the shape that AIP-193 allows: `403 PERMISSION_DENIED (SERVICE_DISABLED)`. If
   no location can be read, the command stops with exit code 2. Messages name the operation, the
   status code and that reason, not the message text of Google or the metadata of the
   `ErrorInfo`, which can repeat input. A name of an unexpected
   shape is skipped with a gap. The run reads at most 500 resources of each kind per location; more
   gives a gap. The calls made once per run (10, 12, 14 and 15) never stop it: a failure becomes the
   gaps that those sections name.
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
    `ancestors`, also when the run collects no identity and no deployed model, because 14 and 15
    need the ancestors; its `auditConfigs` set `request_logging`
    ([deployment-settings-collectors.md](deployment-settings-collectors.md)). Every role that a binding names for a collected identity is read once per run, at
    most 100 roles; only its `includedPermissions` are kept, and title and description are dropped.
    An allow policy that failed to read gives the gap `vertex/<project>/allowPolicy`, naming
    the operation and the status; one that was not returned gives it with that reason. A refused
    credential (401) stops the run with no gap.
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

14. **VPC Service Controls.** A perimeter can refuse requests to a public endpoint from outside
    it, so it decides `network_exposure` of a model on a public endpoint. It is read once per run
    when the `ancestors` of the project asset (12) end with `organizations/<id>`, whether or not
    the project has a deployed model. `ancestors` is a list from the project to the organization,
    such as `projects/<number>`, `folders/<id>`, `organizations/<id>`; any other shape gives
    unknown. The reads are `accessPolicies.list` with `parent=organizations/<id>`, then
    `servicePerimeters.list` of each policy, then `accessLevels.list` of the one policy of the
    perimeter that decides, only when that perimeter names levels. At most 50 policies and 500
    perimeters or levels are read; more gives unknown. A `resources` entry of a perimeter holds the
    project when it is `projects/<number>` of the project or `folders/<id>` of a folder among its
    ancestors. The decision uses `status`, which is enforced, and never `spec`, which is a dry run:

    | State | When |
    |---|---|
    | restricted | the endpoint is not a dedicated public endpoint, exactly one regular perimeter holds the project in `status.resources`, `status.restrictedServices` lists `aiplatform.googleapis.com`, `status.ingressPolicies` is empty, and each name of `status.accessLevels` is a basic access level whose every condition sets only `ipSubnetworks`, without `negate`, and none of them is a range of prefix length 0 |
    | public | the project has no folder or organization above it (see below), or every policy and perimeter was read and no perimeter holds the project in `status`, or the one that holds it does not list `aiplatform.googleapis.com` as restricted |
    | unknown | the endpoint is a dedicated public endpoint (`dedicatedEndpointEnabled` is `true`) and a perimeter would give `restricted`, because Google's table of endpoint types says VPC Service Controls is not supported for it; a perimeter holds the project only in `spec`; a bridge holds it; the perimeter has an ingress policy; an access level is custom, is missing from the list, or has a condition on members, regions, a device policy, required levels, VPC networks or `negate`, or admits every address; any field that decides has another type or value; a call failed or was over the limit; the `ancestors` are not understood |

    Perimeter and level names, titles, resources, ranges, members and egress policies are read
    for the decision and dropped. A perimeter that Google's responses show to a caller is the
    only one that is read: a policy that the identity may not list does not appear in
    `accessPolicies.list`, and the project then reads as public although a hidden perimeter may
    hold it. That limit is in the threat model.

    A project with no folder and no organization, whose `ancestors` are only `projects/<number>`,
    is public without a read. Google's page "Troubleshoot services within perimeter" says: "A
    perimeter can only contain projects from its parent organization." A project outside every
    organization is therefore in no perimeter.

    A failed call gives the gap `vertex/<project>/organization/accessPolicies`,
    `.../servicePerimeters` or `.../accessLevels`, with the operation and the status. The model's
    gap `network_exposure` names the state that made it unknown, never a name or value from a
    response.

15. **Inherited audit configuration.** Google combines the audit configuration of the hierarchy:
    a lower level can enable a log type but cannot disable one that a higher level enables, and
    the exempted principals of every level add up. The `auditConfigs` of the project (12) and of
    each folder and the organization among its `ancestors` are read once per run, whether or not
    the project has a deployed model, with `batchGetAssetsHistory` for the asset name
    `//cloudresourcemanager.googleapis.com/folders/<id>` or `.../organizations/<id>`, the content
    type `IAM_POLICY` and no time window, which returns the current state. The call is a `GET`;
    `getIamPolicy` is a `POST`. A response that does not hold the asset or its `iamPolicy` is not
    read; no policy at all is not the same as an empty one. The configurations of `allServices`
    and `aiplatform.googleapis.com` of all levels together give one of four states:

    | State | When |
    |---|---|
    | on | some level enables `DATA_READ` for them and no `exemptedMembers` appears at any level |
    | exempt | any level lists an exempted member in a `DATA_READ` configuration of them: unknown |
    | off | every level was read and none enables `DATA_READ` for them |
    | unknown | a level could not be read, was not returned or has a field of another shape |

    `request_logging` of a model on a public endpoint is then as in
    [deployment-settings-collectors.md](deployment-settings-collectors.md), section 6. Members are
    never kept. A failed call gives the gap `vertex/<project>/organization/auditConfigs`, with the
    operation and the status.

## Threat model

New input: responses from the Vertex AI, Agent Registry, Model Armor, Cloud Asset, IAM and Access
Context Manager APIs,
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
- [x] A call to an API that is turned off gives a gap that names `SERVICE_DISABLED`, so it does not
      read as a missing permission, and a reason of another shape is dropped.
- [x] Nothing in the tests contacts Google Cloud, and `google-auth` stays an extra.
- [x] A floor setting that does not block makes deployed models fail; one that blocks or cannot be
      read leaves them unknown with a gap.
- [x] Registry MCP servers provide declared tools whose effect follows the MCP hints.
- [x] Project grants give `has_role_on` with a level; an inherited, group, conditional or unread
      grant gives a `roles` gap, never a pass.
- [x] Models without an endpoint become model nodes.
- [x] Every new call is a `GET`, and a canary in every dropped field of the new responses never
      appears in the snapshot, an error or a gap.
- [x] A model on a public endpoint is `restricted`, `public` or unknown by the table of 14, with a
      recorded response for each state, and a dry-run perimeter, a bridge, an ingress policy and a
      level that is not an IP range give unknown.
- [x] `request_logging` follows 15: a higher level cannot be turned off by a lower one, and an
      exemption at any level gives unknown.
- [x] A denied or failed call of 14 or 15 gives a gap that names the operation and the status.
- [x] The reads of 14 and 15 are made once per run, only with `GET`, also with no deployed model,
      and not at all for a project with no organization above it.
- [x] A canary in every dropped field of the new responses never appears in the snapshot, an error
      or a gap, and `schema_version` stays `0.8`.
