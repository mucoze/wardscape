# 0011: A Lambda function is a target through the tools it runs

Status: accepted. The function policy bullet is replaced by
[ADR 0012](0012-function-policies-of-roles.md).

## Context

The roles of agents and of the functions of their action groups often hold `lambda:` actions: an
agent role may invoke the function of its tool, and a function role may change its own code.
`identity_with_excess_access` could not judge them, because `has_role_on` ended only at business
systems, data stores, knowledge sources and models, and the snapshot has no node for a Lambda
function. A tool node stands for an action group or a gateway target, and the function is the code
that runs it.

Two designs were possible. A new node kind for functions would change the snapshot format, the
manifest, the report and every collector, and the rule would still need to know which tool each
function runs. Letting `has_role_on` end at a tool needs no new node kind, because the tool is
already in the snapshot and already says what the code reaches (`reads`, `writes`, `sends_to`).

## Decision

- `has_role_on` may end at a tool. A role on a tool is access to the code that runs it, such as a
  Lambda function.
- The target of a function is each tool that it runs, under the id of the tool. A grant on the ARN
  of a function that runs several tools links an identity to the tools it uses only, when it uses
  one of them, as a grant on a model links an identity to the model nodes of its own agents.
- An agent needs `read` on each tool it can invoke, and a tool needs `read` on itself. Changing the
  function (`write`) or who may call it (`admin`) is excess. An agent whose tools are not known,
  such as an AgentCore runtime, may call any tool, so `read` on a tool is unknown for its role, not
  unused, as for its models and knowledge bases.
- A function policy can add access, so any function among the targets adds a reason to every role
  that is evaluated, as a bucket does (ADR 0010).
- The snapshot schema does not change. The JSON Schema does not list which node kinds a relationship
  may join; the model checks it in code. `schema_version` stays `0.5`.

## Consequences

- Roles of a snapshot with a Lambda tool are `unknown` until a person states their roles in a
  manifest, which can now name tools under `roles`. A name that is now both a tool and another
  target of `roles` is ambiguous and must be qualified, for example `tools.lookup`.
- A snapshot from another tool may state `has_role_on` to a tool. An older wardscape refuses it.
- Moving to a function node later would change the targets of existing `has_role_on` relationships
  and the findings that name them, so this choice is kept stable.
