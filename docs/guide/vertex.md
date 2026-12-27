# Read Google Vertex AI agents from a project

Install the optional Google Cloud support, then collect one or more locations with read-only calls:

```console
$ pip install 'wardscape[gcp] @ git+https://github.com/mucoze/wardscape.git'
$ wardscape collect vertex --project my-project-123 --location europe-west4 -o snapshot.json
$ wardscape scan snapshot.json
```

Credentials are the Application Default Credentials; wardscape never stores or prints them. Give
the identity a custom role with these seven permissions, which only read:

```text
aiplatform.reasoningEngines.list
aiplatform.endpoints.list
aiplatform.models.list
modelarmor.floorSettings.get
agentregistry.mcpServers.list
cloudasset.assets.listIamPolicy
iam.roles.get
```

`roles/aiplatform.viewer` lacks the last four and can also query engines and RAG corpora. A
permission that is missing becomes a gap, never a pass. So does an API that is turned off in the
project, such as Agent Registry or Model Armor. Google refuses both with `403 PERMISSION_DENIED`,
so the gap adds the reason that Google gives, such as `(SERVICE_DISABLED)` for an API that is off.

When the project is in an organization, the run also reads the VPC Service Controls perimeters and
the audit configuration of its folders and organization. That needs four more permissions, granted
at the organization, which only read:

```text
accesscontextmanager.policies.list
accesscontextmanager.servicePerimeters.list
accesscontextmanager.accessLevels.list
cloudasset.assets.exportIamPolicy
```

The collector sends only `GET` requests. In each location it lists Agent Engine reasoning engines,
endpoints, models and the MCP servers of Agent Registry. Once per run it reads the Model Armor floor
setting and the allow policy of the project, with the permissions of each role that the policy
grants to a collected identity. When the project is in an organization, it also reads the access
policies and perimeters of VPC Service Controls and the audit configuration of each folder and the
organization above the project, also when no endpoint serves a model.

- An engine becomes an agent that runs as its service account or agent identity, and a memory bank
  becomes agent memory.
- A deployed model of an endpoint becomes a model deployment. When the floor setting does not block
  prompt attacks, its prompt attack filter is off. Model Armor screens only Gemini calls, so a
  floor setting that blocks leaves it unknown.
- A model on a Private Service Connect or VPC-peered endpoint has `network_exposure` `private`. On
  a public endpoint it is `restricted` when an enforced regular perimeter holds the project and
  restricts `aiplatform.googleapis.com` with no ingress policy and only IP-range access levels, and
  `public` when no enforced perimeter restricts it or the project has no organization. A dry-run
  perimeter, a perimeter bridge, an ingress policy, a dedicated public endpoint (Google does not support VPC Service Controls for it), any other access-level condition, a perimeter
  that could not be read and anything not understood leave it unknown with a gap. A perimeter in an
  access policy that the identity may not list is not seen, so `public` holds for the perimeters
  that the identity can read.
- A model on a public endpoint logs each request (`request_logging`) when the project, a folder or
  the organization turns on Data Access audit logs for Vertex AI or all services and none lists an
  exempted caller. A lower level cannot turn off what a higher one enables, and exemptions add up.
  It does not log when no level turns them on and no access or request-response logging is on.
  An exempted caller at any level, a level that could not be read and private endpoints leave it
  unknown. Threat detection for Vertex AI is part of Security Command Center, which is not
  read, so `threat_protection` is a gap.
- A model that no endpoint serves becomes a model deployment too.
- A registry MCP server becomes a remote MCP server whose tools are declared, with the effect that
  their MCP annotations claim.
- Each identity gets its level (read, write or admin) on the model deployments from the roles that
  the project grants it. Grants from a folder or the organization, through a group or with a
  condition are not read, so they leave the identity's roles a gap.

The tools, sub-agents, knowledge and model of an engine are chosen in its code, which is not read,
so each is a gap that a manifest can fill. The organization reads were also tested on a
Google Cloud organization.
It is tested with responses written from Google's API documents. On Dec 24, 2026 it ran read-only
against a real Google Cloud project, and no call was refused. The collector also has three changes: a
Memory Bank without engine code, which was read as an agent, is now agent memory with no agent; the
floor setting is read in every run, not only when an engine or a deployed model is found; and each
MCP server has one gap for what its tools read, write and send instead of three gaps per tool. The
network exposure and request logging of model deployments were added after the test and have not
run against a real project. See the [specification](../specs/vertex-collector.md).
