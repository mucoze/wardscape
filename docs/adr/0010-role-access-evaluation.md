# 0010: Evaluate role policies conservatively and keep only the result

Status: accepted

## Context

`has_role_on` is a fact in the snapshot that fingerprints, baselines and accepted risks depend on.
The access of a role comes from IAM policies, which can use conditions, denies, `NotAction`,
`NotResource`, boundaries and wildcards that reach beyond the estate. A full IAM simulation needs
the context of every call, the organization's policies and the resource policies. Wardscape has
none of them.

## Decision

- A `has_role_on` relationship states what the identity policies of a role grant on a resource of
  the snapshot. It says nothing about SCPs, boundaries or resource policies.
- Evaluation separates what is certain from what is possible. A level is stated only if both are
  equal. If they differ the access is unknown, never a guess in either direction.
- A construct that the evaluator does not understand makes access possible, never certain, and
  adds a reason to the gap `roles` of the identity. An identity with such a gap cannot pass.
- The evaluator is a pure module. It gets statements and targets and returns levels and reasons
  from a fixed list. Collectors parse documents and drop them. A snapshot never holds a policy
  document, a Sid, a condition or a resource pattern.
- Access levels follow a table in code, not the IAM access level classification, because the rule
  needs the use of a model to be `read`.

## Consequences

- Most roles that reach an S3 data store, or use wildcards, give `unknown` until a person states
  their roles in a manifest. This is the price of never passing on incomplete data.
- Adding a service or resource type later adds table rows and targets, not new rules.
- Changing what a level means, or when access is unknown, changes findings and fingerprints of
  existing baselines, so the choices above are kept stable.
