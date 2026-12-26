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
permission that is missing becomes a gap, never a pass.

The collector sends only `GET` requests. In each location it lists Agent Engine reasoning engines,
endpoints, models and the MCP servers of Agent Registry. Once per run it reads the Model Armor floor
setting and the allow policy of the project, with the permissions of each role that the policy
grants to a collected identity, and the audit configuration of the policy when an endpoint serves a
model.

- An engine becomes an agent that runs as its service account or agent identity, and a memory bank
  becomes agent memory.
- A deployed model of an endpoint becomes a model deployment. When the floor setting does not block
  prompt attacks, its prompt attack filter is off. Model Armor screens only Gemini calls, so a
  floor setting that blocks leaves it unknown.
- A model on a Private Service Connect or VPC-peered endpoint has `network_exposure` `private`. On
  a public endpoint it stays unknown, because a VPC Service Controls perimeter, which is not read,
  may refuse requests from outside it.
- A model on a public endpoint logs each request (`request_logging`) when the project turns on Data
  Access audit logs for Vertex AI or all services with no exempted caller, and does not when it
  turns them off and no access or request-response logging is on. A project under a folder or an
  organization, whose audit configuration is not read, exempted callers and private endpoints
  leave it unknown. Threat detection for Vertex AI is part of Security Command Center, which is not
  read, so `threat_protection` is a gap.
- A model that no endpoint serves becomes a model deployment too.
- A registry MCP server becomes a remote MCP server whose tools are declared, with the effect that
  their MCP annotations claim.
- Each identity gets its level (read, write or admin) on the model deployments from the roles that
  the project grants it. Grants from a folder or the organization, through a group or with a
  condition are not read, so they leave the identity's roles a gap.

The tools, sub-agents, knowledge and model of an engine are chosen in its code, which is not read,
so each is a gap that a manifest can fill. VPC Service Controls and the audit configuration of
folders and the organization are not read.
It is tested with responses written from Google's API documents. On Dec 24, 2026 it ran read-only
against a real Google Cloud project, and no call was refused. The collector also has three changes: a
Memory Bank without engine code, which was read as an agent, is now agent memory with no agent; the
floor setting is read in every run, not only when an engine or a deployed model is found; and each
MCP server has one gap for what its tools read, write and send instead of three gaps per tool. The
network exposure and request logging of model deployments were added after the test and have not
run against a real project. See the [specification](../specs/vertex-collector.md).
