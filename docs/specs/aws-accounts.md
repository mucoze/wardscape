# Specification: collect several AWS accounts in one run

Status: accepted.

## Problem

`wardscape collect bedrock` reads one account (the credentials of one profile or of the default
chain). A team with agents in a production and a staging account scans each apart, so no finding
can span them, and merging two snapshots by hand can merge two IAM roles that have the same name.

## Scope

- `--profile` may repeat: `--profile prod --profile staging`. One snapshot holds all accounts,
  each read with its own profile and the regions given by `--region`.
- A profile name is the account's name in ids. Every id and gap scope carries it.
- An account that cannot be read becomes a gap and the other accounts are still collected.
- The resource limit applies to the whole run.
- With zero or one profile nothing changes: ids, source and errors are as before.

## Out of scope

- Listing accounts with AWS Organizations, and assuming a role into each account. Both need new
  permissions and make the scope depend on account settings. A profile can already assume a role
  (`role_arn` in the AWS configuration), so users can express that without wardscape code.
- Relationships between accounts. A reference to another account stays an external reference.
- A different region list per account.

## Design

1. **Names.** A profile name must match `[A-Za-z0-9_-]{1,64}`; any other stops the command with
   exit code 2 and an error that does not repeat the value. Names are sorted, repeats read once.
2. **Ids.** The account name goes after the kind of an id and of a gap scope:
   `agent/eu-central-1/ABCDEFGHIJ` becomes `agent/prod/eu-central-1/ABCDEFGHIJ`,
   `identity/Role` becomes `identity/prod/Role`, `region/eu-central-1.agents` becomes
   `region/prod/eu-central-1.agents`. The kind stays first because later steps read it there. Two
   accounts therefore never collide. A scope without a kind (`region.limit`) is about the run.
3. **Source.** `bedrock:<region>,<region>@<account>,<account>`, accounts sorted.
4. **An account that fails.** If every region of an account fails, or its profile cannot be used,
   the gap `account.<name>` carries the reason, and the other accounts continue. If every account
   fails, the command stops with exit code 2 and the first error. A gap is never a pass.
5. **Limit.** `MAX_RESOURCES` counts all accounts and regions together; accounts are read in
   sorted order, so the cut is the same each run.
6. **Manifest supplement.** Entries carry the account: `agents: {prod/eu-central-1/ABCDEFGHIJ: ...}`.
   An entry without it stops the command with exit code 2 and names the id to write, as for regions.
7. **Permissions.** None new. The IAM policy in the README applies to each account.

## Threat model

One run holds the credentials of several accounts in turn, never at once in a file; wardscape
stores and prints none. A profile name is user input that becomes part of ids, so it is validated
and never echoed. An unreadable account must not look like an empty one: item 4.

## Acceptance criteria

- [x] Two accounts with the same agent id, role name and Lambda name give distinct resources.
- [x] An account that is denied is a gap that names it; the other account is collected.
- [x] Every account failing stops the collection.
- [x] The limit counts all accounts together.
- [x] One profile gives the ids and source of today.
- [x] Tests use recorded responses (botocore Stubber).
- [ ] A live read of two accounts: no live read was made; the tests use recorded responses.
