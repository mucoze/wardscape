# 0012: Function policies add access only to the role they name

Status: accepted. Replaces the function policy bullet of
[ADR 0011](0011-functions-as-tool-targets.md).

## Context

Since ADR 0011 every role that reaches the function of a tool is `unknown`, because the resource
policy of the function can grant more and was not read. Most such functions have a policy that
lets only the Bedrock service invoke them, so the reason kept nearly every role with a Lambda tool
from passing, and a manifest was the only way out.

A function policy can name many kinds of principal: a service, an account, a role, a session of a
role, a user, everyone, or everyone but some principals (`NotPrincipal`). The rule asks whether a
role holds more access than its agents and tools use, which is the damage that its leaked
credentials could do. Each kind of principal needs a decision on whether its grant is access of the
role.

## Decision

- The statements of a function policy whose principal is the ARN of the role join the statements
  of the role and are evaluated with them (ADR 0010). Within one account a resource policy that
  names a role needs no identity policy, so this access is the role's own.
- A grant to an account, in either form, adds nothing. In the role's account it delegates to the
  identity policies of the account's principals, which are already evaluated; another account is
  not the role's. A grant to a service, a web identity provider, a canonical user, a user or
  another role adds nothing. A Deny for the role's account covers the role.
- A grant to every principal (`*` or `NotPrincipal`) adds no relationship and the reason
  `a function policy grants access to any principal`. The role is not singled out, so a relationship
  would make it fail for a function that it does not use, and its access through that grant is
  still real, so it must not pass.
- A grant to a principal that may be the role adds no relationship and the reason
  `a function policy names a principal that may be the role`: a session of the role, a unique ID, a
  value with a wildcard, an ARN with a literal account where a template has a placeholder, or any
  role when the role's own ARN is not known.
- A Deny that applies to the role joins its statements. One that may apply removes certainty only.
  A function policy governs one form of the function, so its Deny never removes access for good.
- A function whose policy is not read keeps the reason
  `a function policy can grant more and is not read`. From an account the collector reads the
  policies of the function, its versions and its aliases. From a template the
  `AWS::Lambda::Permission` resources are the whole policy of each function the template defines,
  as the template's role policies are the whole policy of its roles.
- The snapshot schema does not change. The reasons are text of the `roles` gap.

## Consequences

- A role whose functions grant only to services or accounts passes or fails on its own policies,
  without a manifest.
- A role can now fail for a function that only its function policy lets it change.
- The decision on account principals rests on the AWS documentation of resource policies, not on a
  test against an account. If a same-account grant to the account root turns out to give access
  without an identity policy, such a grant must become a reason, which makes more roles `unknown`
  and none `pass`.
- A permission that another stack or a person adds to a function of a template is not seen.
