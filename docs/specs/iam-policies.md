# Specification: read what agent and function roles can reach

Status: accepted. The rules that are costly to reverse are in
[ADR 0010](../adr/0010-role-access-evaluation.md) and, for Lambda functions,
[ADR 0011](../adr/0011-functions-as-tool-targets.md) and
[ADR 0012](../adr/0012-function-policies-of-roles.md).

## Problem

`identity_with_excess_access` compares the access of an identity (`has_role_on` with `read`,
`write` or `admin`) with what its agents and tools use. Collectors state no access: every
collected identity has the gap `roles`, so the rule has nothing to judge unless a manifest repeats
the permissions of each role by hand. The permissions themselves are in IAM policies, which the
account and the templates hold.

## Scope

- Read the inline policies and the attached managed policies of the roles of agents and of action
  group Lambda functions, from an account (`iam` read calls) and from a CloudFormation template
  (`AWS::IAM::Role` in the template). The account collector also reads the roles of AgentCore
  runtimes and gateways with the same records and the same evaluator (see 8).
- A pure evaluator that turns policy statements into `has_role_on` relationships with an access
  level on the resources of the snapshot: knowledge bases, the S3 buckets of data sources, the
  models of agents and the Lambda functions that run tools.
- Read the resource policies of the Lambda functions that run tools, from an account (`lambda`
  read calls) and from a template (`AWS::Lambda::Permission`), and add the statements that name a
  role to that role (see 9).
- A gap, an unknown access or a finding for every construct that the evaluator cannot decide.

## Out of scope

- Lambda resources other than functions, such as event source mappings, layers and code signing
  configurations. A `lambda:` action that acts on them is not in the table (see 3).
- Reading permission boundaries, service control policies (SCPs), session policies, resource
  policies other than function policies (bucket and key policies), tags and the policies of users
  and groups.
- The policies of functions in another account or region than the one the collector reads.
- Resolving conditions, `Fn::ImportValue`, parameters, mappings and other stacks.
- Roles of other accounts, and effective access across accounts.

## Design

### 1. Calls

All calls are read-only. The `iam` client is global, so one client serves all regions and a role
is read once per run, even if agents of several regions use it.

| Operation | Use |
|---|---|
| `GetRole` | Does the role exist, and is a permissions boundary set (`PermissionsBoundary` is only tested for presence) |
| `ListRolePolicies` | Names of inline policies (paginated with `Marker`) |
| `GetRolePolicy` | Document of an inline policy |
| `ListAttachedRolePolicies` | ARNs of attached managed policies (paginated) |
| `GetPolicy` | `DefaultVersionId` of a managed policy |
| `GetPolicyVersion` | Document of that version |

Rules:

- Only a role in the account that the collector reads is read. The role name is the last part of
  the ARN, as for the identity node. A role whose account differs from that of the agent (or the
  function) gets the reason `the role belongs to another account` and is not read.
- A managed policy is read once per run, also if several roles attach it.
- A policy document is parsed into statements and dropped at once. The snapshot, gaps, errors
  and logs hold no document, Sid, condition, principal, action or resource text from it. Only the
  evaluator's result stays: levels on node ids, and reasons from the fixed list below.
- A failed call (for example `AccessDenied`) gives the gap `identity/<name>.roles` with the reason
  `<operation> failed: <code>` and the role gets no relationship. A failure that concerns the
  credentials stops the run, as for the other calls. A call that fails before AWS answers, such as
  a connection failure of the global IAM endpoint, gives the gap `<operation>: <error type>` for
  each role that could not be read, and the run goes on. One document that is not valid JSON, has an
  unexpected shape or exceeds a limit gives the reason `a policy document could not be read`. The
  limits are 200 statements per document, 2,000 action and resource patterns per document and 1,024
  characters per pattern; they are far above what IAM allows, so they only stop hostile input.
- A run of `*` in a pattern means the same as one `*` and is matched as one. What a statement names
  is worked out once per kind of resource, not once per target.

### 2. Targets

The evaluator receives the resources of the snapshot with their ARN:

| Node | ARN |
|---|---|
| Knowledge base | `arn:<partition>:bedrock:<region>:<account>:knowledge-base/<id>` |
| S3 bucket of a data source | `arn:<partition>:s3:::<bucket>` (objects: that ARN plus `/<key>`) |
| Model of an agent | `arn:<partition>:bedrock:<region>::foundation-model/<model id>`; a model id of an inference profile or a provisioned model is an ARN already and is used as it is |
| Tool that a Lambda function runs (an action group or a gateway target of type `LAMBDA`) | `arn:<partition>:lambda:<region>:<account>:function:<name>`, without a version or alias (versions and aliases: that ARN plus `:<qualifier>`) |

The nodes of models are one per agent, but the ARN of a model is shared by every agent of that
model. A grant on a model ARN links an identity to the model nodes of its own agents only, when one
of them has that ARN; an identity that serves no agent of that model is linked to all nodes of it.
A knowledge base outside the snapshot is a target only when its reference is an ARN.

The snapshot has no node for a Lambda function. A function is the code of the tools it runs, so the
target of a function is each of those tools, and `has_role_on` can end at a tool. One function can
run several tools, so its ARN names several nodes. As for models, a grant on that ARN links an
identity to the tools it uses only, when one of them has that ARN; an identity that uses none of
them is linked to all of them. An identity uses a tool when the tool runs as it or one of its agents
can invoke it. The ARN of a function is the ARN of the executor, with its version or alias removed,
also when the function itself could not be read. A function named only by a name, or by a value
that a template cannot resolve, has no ARN to evaluate.

The partition follows from the region. The account comes from the ARN of the agent or its role; if
it is unknown the target carries a placeholder. In a template the partition, region and account are
placeholders (`${Partition}`, `${Region}`, `${AccountId}`, the values of `AWS::Partition`,
`AWS::Region` and `AWS::AccountId`), because the deployment is not known. A policy that names the
same placeholders matches. A statement that matches only when these three parts are ignored (it
names a literal region or account where the target has a placeholder) is treated like a condition:
see 4. Ignored parts are compared as one unknown value each, not as wildcards, so that the pattern
of one resource of a template never matches another resource of it.

A function of a template has the name of its `FunctionName`, or the placeholder `${<logical id>}`
when AWS names it, in the same way as a knowledge base.

### 3. Access levels

The level is what the rule compares: `read` is to read or use, `write` is to change, and `admin`
is to change who may access or to do anything. The evaluator classifies actions from a table kept
in code, taken from the Service Authorization Reference of Amazon S3, Amazon Bedrock and AWS
Lambda:

| Target | read | write | admin |
|---|---|---|---|
| Knowledge base | `Retrieve`, `RetrieveAndGenerate`, `GetKnowledgeBase`, `ListDataSources`, `GetDataSource`, `GetIngestionJob`, `ListIngestionJobs`, `GetKnowledgeBaseDocuments`, `ListKnowledgeBaseDocuments` | `StartIngestionJob`, `IngestKnowledgeBaseDocuments`, `DeleteKnowledgeBaseDocuments`, `UpdateKnowledgeBase`, `DeleteKnowledgeBase`, `CreateDataSource`, `UpdateDataSource`, `DeleteDataSource`, `TagResource`, `UntagResource` | none |
| Model | `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`, `ConverseStream`, `CountTokens`, `GetFoundationModel` | none | none |
| Bucket (bucket ARN) | `ListBucket`, `ListBucketVersions`, `ListBucketMultipartUploads`, `GetBucketLocation`, `GetBucketTagging`, `GetBucketVersioning`, `GetBucketAcl`, `GetBucketPolicy` | `PutBucketVersioning`, `PutBucketTagging`, `PutLifecycleConfiguration`, `PutEncryptionConfiguration`, `DeleteBucket` | `PutBucketPolicy`, `DeleteBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`, `PutBucketOwnershipControls` |
| Function | `InvokeFunction`, `InvokeAsync`, `InvokeFunctionUrl`, every `Get` and `List` action on a function (such as `GetFunction`, `GetFunctionConfiguration`, `GetPolicy`, `GetAlias`, `ListVersionsByFunction`, `ListAliases`, `ListTags`) and the reads of durable executions | `UpdateFunctionCode`, `UpdateFunctionConfiguration`, `DeleteFunction`, `CreateFunction`, `PublishVersion`, `CreateAlias`, `UpdateAlias`, `DeleteAlias`, the `Put`, `Update` and `Delete` actions on concurrency, event invoke, code signing, recursion, scaling, provisioned concurrency and runtime management configurations, `TagResource`, `UntagResource` and the actions that change durable executions | `AddPermission`, `RemovePermission`, `PutResourcePolicy`, `DeleteResourcePolicy`, `CreateFunctionUrlConfig`, `UpdateFunctionUrlConfig`, `DeleteFunctionUrlConfig`, `EnableReplication`, `DisableReplication` |
| Bucket (object ARN) | `GetObject`, `GetObjectVersion`, `GetObjectTagging`, `GetObjectAttributes`, `GetObjectAcl`, `ListMultipartUploadParts` | `PutObject`, `DeleteObject`, `DeleteObjectVersion`, `AbortMultipartUpload`, `PutObjectTagging`, `DeleteObjectTagging`, `RestoreObject`, `ReplicateObject`, `PutObjectLegalHold`, `PutObjectRetention` | `PutObjectAcl`, `PutObjectVersionAcl`, `BypassGovernanceRetention` |

- Using a model counts as `read`, because `uses_model` needs `read` in the rule. Invoking a
  function counts as `read` for the same reason: calling a tool is using it.
- A function URL can make the function public, and its configuration is changed with the function
  URL actions, so they are `admin`, like the actions that change the function policy.
- `*` and `<service>:*` are `admin` on every target of that service: they include actions that
  change permissions.
- Action names and services are compared without regard to case. `*` matches any characters and
  `?` one character, also across `:` and `/`.
- A literal action that the table lacks for a target gives that target nothing if the action is in
  the table of another resource type (`bedrock:GetFoundationModel` for a knowledge base) or starts
  with `Get`, `List`, `Describe` or `Head`: it acts on another resource, or its read is not stated.
  Any other literal action is unclassified. A pattern with a wildcard takes the highest level of the
  table actions it matches; it is also unclassified unless it starts with one of those verbs and
  matches only `read` actions, or that level is `admin`. An unclassified action may be anything, so it
  counts as a possible `admin` (see 4).
- Actions of other services, and actions that name no resource of a target (`s3:ListAllMyBuckets`),
  match no target.

### 4. Evaluation

Per target, per action of the table that applies to it, the evaluator reads every statement.

- A statement matches a target if one of its `Resource` patterns matches the target ARN (an exact
  match or a pattern with wildcards). For a bucket, a pattern matches the bucket ARN for bucket
  actions, and any object of the bucket (`<arn>/<key>`) for object actions. A pattern that
  matches only some objects (`<arn>/docs/*`) matches partly.
- Lambda checks the function ARN and the ARN of a version or alias (`<arn>:<qualifier>`)
  separately. A pattern matches a function fully only if it matches both forms (`<arn>*` also
  matches other functions, see the wildcard row below). A pattern that matches one form, such as
  `<arn>`, `<arn>:*` or `<arn>:prod`, matches partly. A qualifier holds no colon, so a wildcard
  before the name of another function does not reach this one through a qualifier.
- An **Allow** without a condition that matches grants the action. A partial match grants it too.
- A **Deny** without a condition and without `NotAction` or `NotResource` that matches fully
  removes the action for good, whatever allows exist.

Two results per target and action: **certain** (granted by an unconditional Allow and touched by
no Deny that could apply) and **possible** (granted by any Allow and not removed by a definite
Deny). The level of a target is the highest level over its actions, once for certain and once for
possible.

| Construct | Result |
|---|---|
| Allow, matches, no condition | Certain grant. A finding if it exceeds what the agent uses |
| Allow with `Condition` | Possible only |
| Allow with `NotAction` or `NotResource` | Possible only: it also grants what the snapshot cannot name |
| Deny with `Condition`, `NotAction`, `NotResource` or a partial match | Removes certainty only: the action is not certain, and stays possible |
| Statement with an unresolved value (template intrinsic, a bad shape) | Possible only for every target, and the reason `a policy value is only known at deployment or when it is used` |
| Resource with an IAM policy variable (`${aws:PrincipalTag/team}`, a `${...}` that holds a colon) | The same as an unresolved value: it is filled in when a request is made |
| Statement that matches only when partition, region and account are ignored | Possible only, with the reason `a statement names a partition, region or account that the template leaves open` |
| An agent uses a knowledge base, model or data store that has no ARN to evaluate (a base outside the template, a model that a template sets at deployment) | The reason `access to a resource of an agent could not be evaluated`, for each identity that serves the agent |
| An identity uses a tool whose function has no ARN to evaluate (an executor that the template cannot resolve) | The same reason, for that identity |
| Unclassified action | Possible `admin` |
| Resource pattern with a wildcard that may match more than the targets (`*`, `arn:aws:s3:::*`, `<bucket>*`) in an Allow whose actions include a service that has targets | The reason `a wildcard reaches resources outside the snapshot`. The targets it matches still get their relationship |
| Permissions boundary set | No relationships; the reason `a permissions boundary is set` |
| Any S3 bucket among the targets | The reason `a bucket policy can grant more and is not read` |
| A Lambda function among the targets whose policy was not read (see 9) | The reason `a function policy can grant more and is not read` |
| A statement of a function policy for every principal, or for a principal that may be the role (see 9) | No relationship from it; the reason `a function policy grants access to any principal` or `a function policy names a principal that may be the role` |

Result for the snapshot:

1. If certain equals possible for a target and the level exists, `has_role_on` with that level.
2. If possible is higher than certain (including: certain is none), `has_role_on` with an unknown
   access (`access` absent). The rule reads this as unknown, and as excess if the agent never uses
   the target, as for a manifest that states no access.
3. If neither exists, no relationship.
4. The gap `identity/<name>.roles` carries the reasons, each from the fixed list, joined with
   `; `, whenever one applies. A gap closes only through a manifest, as before.

SCPs only remove access, so a finding that the policies grant too much stays correct and no SCP can
turn a pass into a wrong one. Resource policies can add access. Function policies are read (see 9);
a bucket among the targets, or a function whose policy was not read, adds the reasons above: a role
in such a snapshot cannot pass until a person states its roles in a manifest.

### 5. The rule

`identity_with_excess_access` keeps its checks. It gains three results:

- An identity that runs as an agent or tool and has a gap `roles` can no longer pass: the result is
  `unknown`, with the message that the policies are not fully known. A `fail` for excess still wins.
- An identity with such a gap and no `has_role_on` at all is `unknown` instead of skipped, so a
  role that could not be read does not disappear from the report. An identity without a gap and
  without relationships stays skipped, as before.
- The messages of `fail` and `pass` stay as they are.
- An agent whose models or knowledge are a gap may use more than the snapshot states, so access
  to such a resource is unknown rather than unused (see 8).

A tool needs `read` on itself, because a role on a tool is access to the code that runs it. An agent
needs `read` on each tool it can invoke, as it needs `read` on its models. Changing the code or the
configuration of a tool (`write`) or who may call it (`admin`) is excess, and a role on a tool that
the identity neither runs nor calls is unused.

The rule needs the gap scopes, so `SecurityGraph` carries them. The engine still reads no files.

### 6. Templates

For each `AWS::IAM::Role` the collector reads `Policies[].PolicyDocument` and
`ManagedPolicyArns`. `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy` (`Roles`) and
`AWS::IAM::RolePolicy` (`RoleName`) are read for the roles that they name by `Ref`, by
`Fn::GetAtt` or by the literal name of a role of the template; a literal name of another role is
not a concern of the template. An entry that the reader cannot link (a parameter, another function,
a `Roles` that is itself a function) may belong to any role, so every role of the template gets
the unresolved reason. A managed policy that the template defines (`AWS::IAM::ManagedPolicy`, by
`Ref`) is read from the template. Any other managed policy ARN is a name that the template does not
contain, so the role gets the reason `a managed policy is not part of the template`, and no network
is used. Values are resolved for string literals and for `Ref`, `Fn::GetAtt` (`Arn`, `KnowledgeBaseArn`,
`KnowledgeBaseId`), `Fn::Sub` and `Fn::Join` over resources of the template and the pseudo
parameters above; anything else is unresolved. `Ref` of an `AWS::Lambda::Function` is its name
and `Fn::GetAtt` `Arn` its ARN, as AWS returns them. A role is attached to its agent or function
with the same reference that the mapping already uses. `PermissionsBoundary` gives the boundary
reason.

### 7. Permissions

The README policy gains `iam:GetRole`, `iam:ListRolePolicies`, `iam:GetRolePolicy`,
`iam:ListAttachedRolePolicies`, `iam:GetPolicy` and `iam:GetPolicyVersion`, and nothing else.
`iam:GetRole` returns the trust policy of the role, which wardscape drops.

For function policies (see 9) it gains `lambda:GetPolicy`, `lambda:ListAliases` and
`lambda:ListVersionsByFunction`, and nothing else. `ListVersionsByFunction` returns the
configuration of each version, environment variables included, as `GetFunctionConfiguration`
does; wardscape keeps only the version numbers.

### 8. AgentCore runtimes and gateways

The account collector reads two more kinds of role with the calls of 1, once per role and run:

- The `roleArn` of each runtime, which the runtime's agent runs as. Its account is that of the
  runtime ARN.
- The `roleArn` of a gateway, only when one of its targets has the credential provider
  `GATEWAY_IAM_ROLE`. Only then is the role the identity of a tool; a role that no identity stands
  for is not read. Its account is that of the gateway ARN. The role of the function of a `LAMBDA`
  target is read as for an action group.

A region that holds runtimes or gateways but no Bedrock agent takes its account from their ARNs,
so that the ARNs of its knowledge bases name the account rather than a placeholder.

The template collector does not read AgentCore resources
([agentcore-collector.md](agentcore-collector.md), Decisions), so these roles come only from an
account.

**Unknown use is not unused.** A runtime chooses its models and knowledge bases in code that
wardscape does not read, so its agent has the gaps `models` and `knowledge`. Its role may reach a
model or knowledge base that the snapshot holds for a Bedrock agent, and nothing says whether the
runtime uses it. Calling that access unused would be a guess. The rule therefore reads the gaps of
each agent that runs as the identity:

| Gap of the agent | Kind of resource it may use | Need |
|---|---|---|
| `models` | Model (`model_deployment`) | `read` at most |
| `knowledge` | Knowledge base (`knowledge_source`) | `read` at most |
| `tools` | Tool (`tool`), which a role reaches through the Lambda function that runs it | `read` at most |

For a role on a resource of such a kind that no relationship states a need for:

- Access `read`, or access of an unknown level, is unknown: "Whether the agents of '<identity>'
  use '<resource>' is not known." It never passes.
- Access `write` or `admin` is excess, because an agent uses a model or a knowledge base only by
  reading it, and a tool only by calling it: "'<resource>' (has write, needs read at most)". The
  role of a runtime whose code changes a knowledge base fails like the role of any agent or
  function with that access; an accepted risk records it if it is intended.

The rule applies to any agent with these gaps, not only to runtimes: a Bedrock agent whose model
or knowledge bases a template sets at deployment, or whose knowledge bases could not be listed,
and a manifest agent that leaves out `models`, `knowledge` or `tools` have them too, and the same
guess would be wrong there. A runtime also has the gap `tools`, because its code chooses which tools
it calls; a gateway target that a Lambda function runs is such a tool. It does not apply to:

- Data stores and business systems. Every collected agent has the gap `inputs`, and treating it as
  use would make every bucket that a role reaches unknown. A bucket that no agent or tool is known
  to use stays excess; a manifest states the use.
- The identity of a tool. A tool with its own identity does not retrieve or call a model through
  its agent, so the gaps of the agent do not change what the tool's identity needs. A gateway role
  is the identity of its tools and is judged like the role of a function: access that no tool is
  known to use is excess.

A manifest that states `models`, `knowledge` and `tools` for the runtime closes those gaps, and the
rule then judges the role from what the manifest states.

### 9. Function policies

A Lambda function has a resource policy, and each published version and alias has one of its own.
Within one account a statement there that names a role lets the role call or change the function
even when the role's own policies do not, so a role that reaches the function of a tool can only be
decided once these policies are read. The rules that are costly to reverse are in
[ADR 0012](../adr/0012-function-policies-of-roles.md).

**From an account.** For each function that a tool runs, once per run, and only when the roles are
read (the IAM client is present):

| Operation | Use |
|---|---|
| `GetPolicy` | The policy of the function and, with `Qualifier`, of each version and alias. `ResourceNotFoundException` means there is no policy |
| `ListAliases` | Names of the aliases (paginated with `Marker`) |
| `ListVersionsByFunction` | Numbers of the published versions (paginated with `Marker`). `$LATEST` is the function itself; Lambda adds no policy to it |

- Only a function of the account and region that the collector reads is read: the regional client
  cannot tell a missing policy of another function from a missing function. Any other function gets
  the gap `<tool>.function_policy` with the reason
  `the function is in another account or region, or the account is not known`.
- A failed call gives the gap `<tool>.function_policy` with `<operation> failed: <code>`, as in 1.
  More than 100 versions and aliases give the reason
  `more versions and aliases than the limit; their policies were not read`. In either case the
  roles that reach the function get the reason `a function policy can grant more and is not read`.
- A document is parsed with the limits of 1 and dropped at once. One that cannot be read gives the
  reason `a policy document could not be read`.

**From a template.** The `AWS::Lambda::Permission` resources of the template are the whole policy
of each function that the template defines, as the role policies of the template are the whole
policy of its roles (6). A permission belongs to the function that its `FunctionName` names: a
`Ref` or `Fn::GetAtt` `Arn` of a function of the template, its name, or its full or partial ARN,
with or without a qualifier. `Principal` and `Action` become one Allow statement. `SourceArn`,
`SourceAccount`, `PrincipalOrgID`, `EventSourceToken`, `FunctionUrlAuthType` and
`InvokedViaFunctionUrl` are conditions; only their presence is kept, never their value.

- A permission whose `FunctionName` cannot be resolved may belong to any function, so every
  function of the template gets the reason
  `a policy value is only known at deployment or when it is used`.
- A permission for a function outside the template is not read. That function has no policy that
  was read, so the roles that reach it get the function policy reason.
- The ARN of a role of the template carries the placeholders of 2, so a permission that names it
  with `Fn::GetAtt` `Arn` matches it. A role named at deployment has no ARN, so a permission that
  names any role may be it.

**Statements of a role.** The statements of a function policy whose principal is the role join the
statements of the role before evaluation (4). Each one governs only the function, version or alias
that holds the policy, whatever its `Resource` says, so a Deny there matches partly. Principals are
read from `AWS`; a service, a web identity provider and a canonical user are never a role.

| Principal | Allow | Deny |
|---|---|---|
| The ARN of the role: same account, name compared without regard to case, path ignored | Joins the role's statements | Joins the role's statements |
| The role's account (`123456789012`, `arn:aws:iam::123456789012:root`) | Nothing | Joins the role's statements |
| Another account, a service, a user, another role | Nothing | Nothing |
| `*` | No relationship; the reason `a function policy grants access to any principal` | Joins the role's statements |
| `NotPrincipal` | The same reason | Removes certainty only |
| A principal that may be the role or its account: a session of it, a unique ID, a value with a wildcard, a literal account where the template has a placeholder, any role or account when the role's ARN is not known, another kind of ARN | No relationship; the reason `a function policy names a principal that may be the role` | Removes certainty only |
| A value that the template cannot resolve | No relationship; the reason `a policy value is only known at deployment or when it is used` | Removes certainty only |

A statement of the role whose action or condition the template cannot resolve also adds that last
reason. An Allow for an account delegates to the identity policies of the account's principals,
which are already evaluated, so it adds nothing; a Deny for an account covers every principal of
it. This rests on the AWS documentation of resource policies and was not tested against an account
(ADR 0012). For an Allow, a principal that may only be the role's account adds nothing either.

## Threat model

New: IAM read calls, and policy documents that cross in from an account or a template. A policy can
contain names, ARNs and conditions that an attacker controls, and a very large or hostile document.
Documents are parsed with a size limit, read through an allowlist of keys and dropped; no
reason repeats a value. A construct the evaluator does not understand never yields a pass. Rows are
added to the threat model. Function policies and `AWS::Lambda::Permission` resources cross in the
same way (see 9); `ListVersionsByFunction` also returns the environment variables of each version,
which are dropped with the rest of the configuration.

## Acceptance criteria

- [x] Evaluator tests use policy documents written by hand in the shape of the AWS managed
      policies (S3 read only and full access, Bedrock read only and full access, administrator,
      Lambda logging) and realistic inline policies, with pass, fail and unknown results. AWS
      documents are not copied, because their license is not stated (ADR 0004).
- [x] A Deny or a condition never gives `pass`, tested for each construct in the table.
- [x] Stubber tests cover each of the six calls and `AccessDenied` on each.
- [x] Canary values in documents reach no snapshot, gap or error.
- [x] The template collector reads inline and managed policies and gives gaps for the rest.
- [x] The README policy gains only the six IAM calls; threat model rows are added.
- [x] Golden files are reviewed, not regenerated to pass.
- [x] Stubber tests read the role of a runtime, and the role of a gateway only when a target signs
      with it; a denied call gives a gap, and a role of another account is not read.
- [x] Access of a runtime's role to a model or knowledge base is unknown, never unused or pass;
      `write` or `admin` on one is excess; a manifest that states the use lets the rule judge it.
- [x] Lambda functions: `lambda:` actions of agent and function roles give `has_role_on` on the
      tools that a function runs, from an account and from a template, with the levels of the
      table; versions and aliases match partly; a shared function links only the tools that an
      identity uses; the rule needs `read` on the tools that an identity runs or calls.
- [x] A manifest can state roles on tools, so it can close the gap of such a role.
- [x] Function policies: a role whose functions grant only to services or accounts is decided
      without a manifest, from an account and from a template.
- [x] A function policy statement that names the role adds its access: changing the code is
      `write`, invoking is `read`.
- [x] An unread, refused, over-limit or unlinkable function policy keeps the role `unknown` with a
      reason; Stubber tests cover `AccessDenied` on each of the three calls.
- [x] A grant to every principal, or to a principal that may be the role, keeps the role `unknown`
      and adds no relationship.
- [x] Canary values in function policies and permissions reach no snapshot, gap or error.
- [x] The README policy gains only `lambda:GetPolicy`, `lambda:ListAliases` and
      `lambda:ListVersionsByFunction`.
