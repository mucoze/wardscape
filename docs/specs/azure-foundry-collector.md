# Specification: collect Azure AI Foundry projects, agents and deployments

Status: accepted. This is step G of [mcp-delegation-memory.md](mcp-delegation-memory.md). Sections
9 to 13 close the gaps that the first version left: the tools, knowledge, memory and delegation of
prompt agents, the role assignments of agent identities and the content filter policies of
deployments. Sections 14 to 17 add three attributes of a model deployment, network exposure, request
logging and threat protection, and read them from the network settings, Azure Monitor diagnostic
settings and Defender for AI setting of each account.

## Problem

Teams that build on Azure run agents in Azure AI Foundry (Foundry Agent Service) and serve models
from Foundry model deployments. A scan of a Bedrock account or a project directory shows none of
them. Only the Azure resource can show which identity an agent runs as, which model, tools, MCP
servers, knowledge and memory it uses, what that identity may do and whether the deployment filters
prompt attacks and accepts shared keys.

The snapshot could not say who can reach a model endpoint over the network, whether the platform
logs the requests it serves, or whether a threat detection service watches them. Azure states all
three on the account that serves the deployments, but without an attribute to hold them, reading
them changed no result.

## Scope

- A command `wardscape collect azure --subscription ID --resource-group NAME [--account NAME]...
  [--manifest PATH]` that reads the Foundry accounts of one resource group, their projects,
  deployments, content filter policies and agents, and the role assignments of the identities the
  agents run as, and writes a snapshot. Facts are `observed`.
- Three optional attributes of `model_deployment`: `network_exposure`, `request_logging` and
  `threat_protection` (see 14). Every collector that does not set them leaves them unknown; a
  manifest can state them for its `models`.
- In the same run, the network settings of each account (from the account list), its Azure Monitor
  diagnostic settings and its Defender for AI settings, which set the three attributes of its
  deployments (see 15 to 17).
- An optional dependency on `azure-identity` and `requests`, installed with
  `pip install wardscape[azure]`. Both are imported only by the transport that signs requests.
- Tests that use recorded responses behind a fake transport. No test or CI job calls Azure. The
  fixtures are written from Microsoft's public reference, not recorded from a subscription: the
  Cognitive Services management operations (`2025-06-01`), the Foundry `v1` OpenAPI description
  (`specification/ai-foundry/data-plane/Foundry` in `Azure/azure-rest-api-specs`), the
  Authorization role assignment operations (`2022-04-01`) and the published list of Azure built-in
  roles.
- Least privilege in the documentation: `Reader` on the resource group for the management calls,
  which includes reading role assignments and content filter policies, and `Foundry User` (earlier
  named `Azure AI User`) on each project for the agent list.

## Out of scope

- Several subscriptions or resource groups in one snapshot. Collect each and scan them separately.
- Validation against more real subscriptions. One read-only run is recorded in
  [CHANGELOG.md](../../CHANGELOG.md).
- Rules that read the three new attributes. They are specified in
  [deployment-exposure-rules.md](deployment-exposure-rules.md).
- Private endpoint connections. A private endpoint adds a path from one virtual network and never
  lets an address on the public internet in, so it cannot change `network_exposure`; which
  organization owns the network that holds it cannot be told from its id. They are received with
  the account and dropped.
- Outbound settings: `restrictOutboundNetworkAccess`, `allowedFqdnList` and the `networkInjections`
  that place agents in a subnet. They limit where the account and its agents can send, which no
  attribute of a deployment holds.
- The subscription's Defender plan (`Microsoft.Security/pricings`). Reading it needs a role on the
  subscription, and the account's own Defender for AI setting states whether protection is on for
  the account (see 17).
- The `audit_logging` of agents. The `RequestResponse` log records each request to the account,
  not each tool call that an agent makes, so it can never make an agent logged; whether a project
  sends agent traces to Application Insights is not read.
- Whether a log destination exists, keeps logs long enough or is protected, and the content of any
  log. Diagnostic settings are read; logs never are.
- The tools, knowledge, memory and delegation of hosted, workflow, external and voice agents. Their
  code or workflow chooses them, and it is not read (see 9).
- Which tools an MCP server provides when the definition does not list them; that needs a running
  server.
- Memory store settings, such as retention. Listing memory stores needs a preview feature header,
  and no rule reads retention.
- Role assignments on knowledge sources, MCP servers and other resources outside the Foundry
  account; custom role definitions; deny assignments; the conditions of role assignments.
- Threads, runs, files, vector store contents and the contents of an agent's instructions. Contents
  are never read.

## Design

1. **Calls.** All calls are `GET`. The transport has no other method.

   | Resource | Operation | Host |
   |---|---|---|
   | accounts | `Microsoft.CognitiveServices/accounts` list by resource group, `api-version=2025-06-01` | `management.azure.com` |
   | projects | `accounts/<account>/projects` list, same version | `management.azure.com` |
   | deployments | `accounts/<account>/deployments` list, same version | `management.azure.com` |
   | content filter policies | `accounts/<account>/raiPolicies` list, same version | `management.azure.com` |
   | agents | `GET /api/projects/<project>/agents?api-version=v1` | `<account>.services.ai.azure.com` |
   | role assignments | `Microsoft.Authorization/roleAssignments` list for the resource group, `api-version=2022-04-01`, `$filter=assignedTo('<principal id>')`, once per identity | `management.azure.com` |
   | diagnostic settings | `accounts/<account>/providers/Microsoft.Insights/diagnosticSettings` list, `api-version=2021-05-01-preview` | `management.azure.com` |
   | Defender for AI settings | `accounts/<account>/defenderForAISettings` list, `api-version=2025-06-01` | `management.azure.com` |

   Management lists follow `nextLink`, only when it stays on `management.azure.com`. The agent list
   is paginated with `limit`, `after`, `has_more` and `last_id`. Only accounts of kind `AIServices`
   are read; others are not Foundry resources. `--account` limits the run to the named accounts.
   Tokens come from `DefaultAzureCredential`, with the scope `https://management.azure.com/.default`
   for management calls and `https://ai.azure.com/.default` for agent calls.
2. **Agent.** The key is `<account>/<project>/<agent name>`, the node `agent/<key>`, the name the
   agent's `name`. A live subscription names a project `<account>/<project>`, while Microsoft's
   examples show `<project>` alone; both are read, and `<project>` is the name in the agent call
   and the key. A project name whose first part is another account, or that has more parts, is
   skipped with a gap. The identity is `instance_identity.principal_id`, else the system-assigned
   `identity.principalId` of the project, which prompt agents use. It becomes an `identity` node
   named by the principal id, which the agent `runs_as`. Without either, the gap `agent/<key>.identity`.
3. **Model.** `definition.model` of the latest version: if it names a deployment of the same
   account, the agent `uses_model` that deployment; otherwise the gap `agent/<key>.models`. The
   fields `users`, `inputs` and `guardrail` stay gaps.
4. **Deployment.** Each `deployments` entry becomes `model/<account>/<deployment name>`, a
   `model_deployment` named by `properties.model.name`, else the deployment name.
   `key_access_enabled` is `false` when `properties.disableLocalAuth` of the account is `true`, and
   `true` when it is `false`, `null` or absent: only `true` turns keys off, and Azure's built-in
   policy "Azure AI Services resources should have key access disabled" flags every account where
   it is not `true`. A live account that never set it returned no value. Another value, or an
   account without `properties`, leaves it unknown with the gap `<model>.key_access_enabled`.
   `prompt_attack_filter` follows from its content filter policy (see 12).
5. **Application.** One `ai_application` node `app/<account>` contains every agent of the account.
6. **What is received but never kept.** Responses also carry endpoints, tags, locations, network
   rule addresses and subnet ids, private endpoint connections, outbound settings, diagnostic
   setting names and destinations, retention policies, instructions, tool configuration, server
   URLs, headers, OAuth tokens, OpenAPI documents, function parameters, descriptions, version
   history, sku, blocklists and role assignment descriptions. Only
   the fields named in this specification are copied; each response is dropped at once, never
   logged.
7. **Failures.** Missing credentials, an unknown resource group and a response of `401` stop the
   command with exit code 2. A call that fails for one account, project or resource kind, such as
   `403` or `404`, becomes a gap with the scope `azure/<account>/<kind>` that names the operation
   and the status, never `pass`. If the account list cannot be read, or no resource kind of any
   account can be read, the command stops with exit code 2. Messages name the operation and the
   status code, not the message text of Azure. A name of an unexpected shape is skipped with a gap.
   The run reads at most 500 resources of each kind per account, and 500 tools per agent; more
   gives a gap.
8. **Input checks.** `--subscription` must be a GUID, `--resource-group` and `--account` must match
   the shapes Azure allows; a value of another shape stops the run without being repeated.
9. **Definition of an agent.** Only a `prompt` agent states its tools: they are `definition.tools`.
   For it, the fields `tools`, `knowledge`, `delegates_to`, `reads_memory` and `writes_memory` are
   complete unless a gap below says otherwise. For a `hosted` agent the code chooses them, for a
   `workflow` agent the workflow does, and other kinds are not mapped: each of those fields is a gap
   that names the kind. A definition that is not an object, or tools that are not a list, leave all
   five as gaps. `skills` or a `harness` in a prompt definition add tools that are not listed, so
   `tools` stays a gap. Each entry of `tools` maps by its `type`; a name that is used in an id must
   have the shape of a resource name, or it is skipped with the gap `tools`:

   | `type` | Snapshot |
   |---|---|
   | `function`, `custom` | `tool/<key>/<name>`, origin `application`; the application runs the call, so the gap `identity` |
   | `openapi` | `tool/<key>/<openapi.name>`; `caller_authentication` is false when `openapi.auth.type` is `anonymous`, else unknown; the gap `origin` |
   | `azure_function` | `tool/<key>/<azure_function.function.name>`, origin `application`; the gap `identity`, because the function app's identity is not read |
   | `code_interpreter` | `tool/<key>/code_interpreter`, origin `platform`, effect `code_execution` |
   | `mcp` | see 10 |
   | `file_search` | a `knowledge_source` `index/<account>/<project>/<vector store id>` for each of `vector_store_ids`, which the agent `retrieves_from` |
   | `azure_ai_search` | a `knowledge_source` `index/<account>/<project>/<connection>/<index_name>` for each index, `<connection>` the last segment of `project_connection_id`; an index without `index_name` gives the gap `knowledge` |
   | `bing_grounding`, `bing_custom_search_preview`, `web_search`, `web_search_preview` | the agent `ingests` the `external_input` `input/web-search`, named `web search results`, with trust `untrusted` |
   | `memory_search_preview` | see 11 |
   | `a2a`, `a2a_preview` | the gap `delegates_to`: the remote agent is outside the snapshot |
   | `sharepoint_grounding_preview`, `fabric_dataagent_preview`, `fabric_iq_preview`, `work_iq_preview` | the gap `knowledge`, naming the type |
   | any other | the gap `tools`, naming the type when it has the shape of a type name |

   A tool node gets the gaps `reads`, `writes` and `sends_to`, and `effect` unless the table sets
   it. A knowledge source gets the gap `content`, because the documents it holds are not read. The
   agent `can_invoke` each tool.
10. **MCP servers.** An `mcp` entry becomes `mcp/<key>/<server_label>`, an `mcp_server` with
    transport `remote`, because Foundry reaches it over the network. Its `origin`,
    `caller_authentication` and `version_pinned` stay unknown: the URL, the connector and the
    connection do not say who runs it, and a URL fixes no version. The names in `allowed_tools` (a
    list, or `tool_names` of a filter object) become tools `tool/<key>/<server_label>/<name>` that
    the server `provides` and the agent `can_invoke`, each with the gaps of a tool, `origin`, and
    `identity`, because the server runs the calls with credentials that are not read. Without names, the server gets the gap `provides` and the agent the gap `tools`.
    `require_approval` sets the `approval` of each `can_invoke`: `always`, or no value (the
    documented default is `always`), gives `human`, because the service asks the application before
    each call; `never` gives `none`. An object gives `human` to the names in `always.tool_names`,
    `none` to those in `never.tool_names`, and to the others `human`, or unknown when either part
    filters by `read_only`, because which tools a server marks read-only is not known.
11. **Memory.** A `memory_search_preview` entry becomes `memory/<account>/<project>/<memory_store_name>`,
    an `agent_memory` that the agent `reads_memory` and `writes_memory`, because the tool updates
    memories after a conversation. Its `scope` is `user` for the template `{{$userId}}`, which the
    service fills with the signed-in user, and `shared` for any value without `{{`, which every
    caller shares. Any other template, or agents that use the store with different scopes, leave it
    unknown with the gap `scope`.
12. **Content filter policies.** `properties.raiPolicyName` of a deployment names a policy of the
    account's `raiPolicies` list. Its `contentFilters` entries named `Jailbreak` (prompt attacks of
    users) and `Indirect Attack` (attacks in documents and tool results) decide
    `prompt_attack_filter`: true when both are `enabled` and `blocking`; false when either is
    present but not enabled or not blocking; unknown otherwise, with the gap
    `<model>.prompt_attack_filter`. A deployment without a policy name, a policy that is not
    listed, and a list that could not be read also give that gap. An agent whose definition names a
    policy in `rai_config.rai_policy_name` applies it to its calls of the deployment, so that policy
    joins the deployment's own: one that does not block makes `prompt_attack_filter` false, and one
    that is unknown leaves it unknown. Microsoft's REST examples show only `Jailbreak`; the name
    `Indirect Attack` is taken from the documentation of the azurerm Terraform provider, so a policy
    that names it otherwise stays unknown, never true.
13. **Role assignments.** For each `identity` node, the collector lists the role assignments of its
    principal id at, above and below the resource group; `assignedTo` includes assignments to
    groups the principal belongs to. The `scope` of an assignment decides its targets:
    the root, a management group, the subscription or the resource group reach every deployment of
    the snapshot, an account reaches its deployments, and a deployment itself. A scope on another
    part of an account, such as a project, gives the reason `a role on a project or another part of
    an account is not mapped to deployments`. A scope on another resource reaches no node of the
    snapshot and is ignored. The last segment of `roleDefinitionId` decides the access, from this
    table of built-in roles:

    | Access | Roles | Why |
    |---|---|---|
    | `read` | Reader, Cognitive Services Data Reader, Cognitive Services OpenAI User, Foundry Agent Consumer, Foundry Project Runtime User | They read or use, and change nothing |
    | `write` | Contributor, Cognitive Services Contributor, Cognitive Services OpenAI Contributor, Azure AI Administrator, Azure AI Developer, Cognitive Services User, Foundry User | They change deployments, or their data actions on `Microsoft.CognitiveServices/*` or `OpenAI/*` change the content of the account, such as agents and files |
    | `admin` | Owner, User Access Administrator, Role Based Access Control Administrator, Foundry Owner, Foundry Account Owner, Foundry Project Manager | They can create role assignments |

    Another role gives a `has_role_on` with unknown access and the reason `a role that is not in the
    table of built-in roles is not evaluated`. An assignment with a `condition` gives unknown access
    and the reason `a role assignment has a condition, which is not evaluated`. Per target the
    highest level wins; an unknown access stays unknown unless another assignment gives `admin`.
    The reasons form the gap `identity/<id>.roles`, joined with `; `. A failed list gives that gap
    with the operation and the status, and no relationship.
14. **Attributes.** A `model_deployment` gains three optional attributes. Each is unknown unless a
    collector or a manifest states it, and a rule must treat unknown as unknown.

    | Attribute | Values | Meaning |
    |---|---|---|
    | `network_exposure` | `public`, `restricted`, `private` | Who can reach the endpoint that serves the deployment. `public`: any address. `restricted`: only public address ranges or virtual networks that the configuration lists, and private endpoints. `private`: no public address, only private endpoints and services of the platform that the configuration trusts |
    | `request_logging` | boolean | Whether the platform that serves the deployment records each request, with its time, operation and outcome, in a log that the team keeps |
    | `threat_protection` | boolean | Whether a threat detection service outside the application inspects requests to the deployment and raises alerts on attacks such as jailbreaks and credential theft |

    They join snapshot `schema_version` `0.8`, which no release has written yet (release 0.2.0
    writes `0.7`), so the version does not rise again; the schema is regenerated.
15. **Network exposure.** It is a setting of the account and applies to each of its deployments,
    read from the account's `properties`:
    - `publicNetworkAccess` `Disabled` gives `private`.
    - `Enabled` with no `networkAcls`, or with `defaultAction` `Allow`, gives `public`.
    - `Enabled` with `defaultAction` `Deny` gives `public` when an entry of `ipRules` covers every
      address (a range of length `/0`), else `restricted` when `ipRules` or `virtualNetworkRules`
      lists any entry, else `private`. The size of other ranges is not judged. `bypass`, which lets
      trusted Azure services through, does not change the value.
    - Anything else leaves it unknown with the gap `<model>.network_exposure`: no
      `publicNetworkAccess`, another value, `networkAcls` without a known `defaultAction`, rules
      that are not lists, or an IP rule that is not an address or range.
16. **Request logging.** The collector lists the account's diagnostic settings. A setting logs
    requests when one of its `logs` entries has `enabled` `true` and names the category
    `RequestResponse` or the category group `allLogs`, and the setting names a destination:
    `workspaceId`, `storageAccountId`, `eventHubAuthorizationRuleId` or `marketplacePartnerId`.
    One such setting makes `request_logging` true for every deployment of the account. Otherwise
    it is false, unless a setting enables another category group, whose categories are not read, or
    enables `RequestResponse` without a destination named above; either leaves it unknown. A list
    that could not be read leaves it unknown too. Unknown gives the gap `<model>.request_logging`.
17. **Threat protection.** The collector lists the account's Defender for AI settings; Microsoft
    describes their `state` as "Defender for AI protection is enabled on this resource". When every
    listed setting is `Enabled`, `threat_protection` is true for a deployment whose
    `properties.model.format` is `OpenAI`, and unknown for others, because Defender for AI Services
    inspects Azure OpenAI models and a list of other models that is not checked. When every listed
    setting is `Disabled`, it is false for every deployment. No setting, settings that disagree, a
    state of another value or a list that could not be read leave it unknown. Unknown gives the gap
    `<model>.threat_protection`.

    The two lists of 16 and 17 are read only for an account that lists at least one deployment,
    because they set nothing else. Like content filter policies, they do not count as a readable
    resource kind of the account (see 7), and a failed list gives a gap with the scope
    `azure/<account>/diagnosticSettings` or `azure/<account>/defenderForAISettings`.

## Threat model

New input: responses from Azure management and Foundry APIs, which anyone who can edit a resource
can shape. Agent definitions carry MCP server URLs, headers and OAuth tokens, OpenAPI documents and
function schemas; only the type, the names and the fields in 9 to 11 are read. Names pass through
the same checks as other collectors: ids are limited to a safe alphabet, names are escaped on
output, and no value from a response appears in an error. The transport only issues `GET`, and it
refuses a `nextLink` to another host so that a response cannot send the bearer token elsewhere. The
role table is kept in code; a role that Microsoft changes later is evaluated by the old table until
it is updated. Network rules carry addresses and subnet ids, and diagnostic settings carry the ids of
workspaces, storage accounts and event hubs that hold logs; only whether they are present and the
length of an address range are read, so none of them reaches the snapshot. A false `private`,
`true` or `false` could make an endpoint look safer than it is, so every value that is not
understood gives unknown. The threat model is updated.

## Acceptance criteria

- [x] `collect azure` exists and states that it needs `wardscape[azure]`.
- [x] Agents, deployments, identities and model links map as above, tested with fixtures built from
      the reference documentation.
- [x] An account that leaves `disableLocalAuth` unset gives its deployments `key_access_enabled`
      true, as in 4; a value of another type gives unknown and a gap.
- [x] A canary placed in every dropped field never appears in the snapshot, an error or a gap.
- [x] A denied or failed call gives a gap or exit code 2 as above, never an empty list that reads
      as none.
- [x] Nothing in the tests contacts Azure, and `azure-identity` stays an extra.
- [x] The tools, MCP servers, knowledge, memory and delegation of a prompt agent map as in 9 to 11;
      an unmapped type or agent kind gives a gap, never an empty list.
- [x] Role assignments give `has_role_on` with the access of the table, unknown access and a gap
      for anything else, as in 13.
- [x] Content filter policies set `prompt_attack_filter` as in 12.
- [x] `model_deployment` has the three attributes of 14, a manifest can state them, and the
      snapshot schema lists them.
- [x] Network settings, diagnostic settings and Defender for AI settings set them as in 15 to 17,
      tested for each value, for unknown and for a list that could not be read.
- [x] A canary placed in every dropped network, diagnostic and Defender field never appears in the
      snapshot, an error or a gap.
