# Read what roles can reach

The rule `identity_with_excess_access` compares what an identity can reach with what its agents
use. wardscape reads the access from the policies of the roles of agents and of the functions of
their action groups, so you need not state it in a manifest. Both the account collector and the
template collector do this. The account collector also reads the roles of AgentCore runtimes and
gateways. Policy documents are parsed and dropped at once; the snapshot keeps
only the level (`read`, `write` or `admin`) on each resource it holds: knowledge bases, the S3
buckets of data sources, the models of agents and the tools that Lambda functions run.

A snapshot has no node for a function, so a role on a function is a role on each tool that the
function runs. Invoking or reading a function is `read`, changing its code or configuration is
`write`, and changing who may call it, such as with `lambda:AddPermission` or a function URL, is
`admin`. An agent needs `read` on the tools it calls and a function role `read` on the tools it
runs; more is excess. A policy may name a version or alias of the function (`<arn>:prod`).

In a template, wardscape reads the `Policies` and `ManagedPolicyArns` of each `AWS::IAM::Role` and the
policy resources that name a role: `AWS::IAM::ManagedPolicy`, `AWS::IAM::Policy` and
`AWS::IAM::RolePolicy`.

wardscape also reads the resource policy of each function that runs a tool: from an account the
policies of the function, its versions and its aliases, and from a template its
`AWS::Lambda::Permission` resources. A statement that names the role's ARN adds to that role's
access. A grant to a service, such as `bedrock.amazonaws.com`, or to an account adds nothing, so a
role whose functions only Bedrock may invoke can pass without a manifest.

Whatever wardscape cannot decide is never a pass. The role gets the gap `roles` with the reasons,
and the rule reports `unknown` unless it already found excess:

- A condition, `NotAction` or `NotResource`, a deny that may apply to only part of a resource, and
  a value that a template leaves open, or an IAM policy variable such as `${aws:username}`, make
  access possible but not certain.
- A wildcard that also reaches resources outside the snapshot, such as `Resource: "*"`, keeps the
  access it gives to the resources in the snapshot and adds a reason.
- A permissions boundary hides what the role can really do, so the role gets no access, and a
  reason.
- Bucket policies, service control policies and session policies are not read. Because a bucket
  policy can grant more, a role in a snapshot with an S3 data source cannot pass until a person
  states its roles in a [manifest](manifest.md#combine-a-manifest-with-a-collector). A manifest states a role on
  a tool by the tool's name, for example `roles: {SupportAssistant/lookup: read}`.
- A function policy that grants to every principal (`*`), or to a principal that may be the role,
  such as a session of it, is a reason. So is a function policy that could not be read: a refused
  call, more than 100 versions and aliases, a function in another account or region, or a function
  outside the template.
- A managed policy that a template names by ARN is not in the template, so it is a reason.
- A model, knowledge base, data store or tool function that an identity uses but that has no ARN
  to evaluate, such as a knowledge base outside the template or a function that the template takes
  from another stack, makes the role open.
- Access to resources the snapshot does not hold, and to Lambda resources other than functions,
  such as event source mappings and layers, is not evaluated.

An agent whose models, knowledge bases or tools are not known may use any of them. An AgentCore
runtime is such an agent, because its code chooses them. Read access of its role to a model,
knowledge base or tool is then `unknown`, not unused; `write` or `admin` on one still fails,
because an agent only reads or calls them. A manifest that states the runtime's `models`,
`knowledge` and `tools` lets the rule judge the role.

The specification is [docs/specs/iam-policies.md](../specs/iam-policies.md).
