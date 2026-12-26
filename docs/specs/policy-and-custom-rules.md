# Specification: an organization policy file and custom rules

Status: accepted and built. The decision to avoid running code from a
rule file is in [ADR 0015](../adr/0015-declarative-policy-and-custom-rules.md).

## Problem

An organization that runs wardscape in many repositories wants two things the built-in rules cannot
give. First, one file that states its own bar: the lowest severity that fails a build, which
failures can never be accepted, and how long an acceptance may last. Today each pipeline repeats
these options by hand, and any pipeline can loosen them. Second, rules for its own conventions, for
example "every tool that writes must log each call", which wardscape cannot
know.

## Scope

- `--policy FILE` for `wardscape scan` and `wardscape diff`: a YAML file that can only make a run
  stricter.
- `--rules FILE` (repeatable) for `wardscape scan` and `wardscape diff`, and a `rules` list in the
  policy file: custom rules written as data, not code, over node attributes of the snapshot.
- A published schema for the rule file (`wardscape schema rules`) and a promise about which parts
  change only by addition (see Stability).
- Findings from custom rules appear in every output format with the same fields as built-in ones.

## Out of scope

- Code in rules. No Python, no plugin entry points, no expressions with function calls or regular
  expressions. See the ADR.
- Rules that follow paths between nodes. The first version judges one node at a time. Path rules
  are decided later, once the node rules have users.
- A policy that loosens anything: it cannot disable a built-in rule, lower a severity, accept a
  failure or change a status.
- Fetching a policy from a URL, inheritance between policy files, signatures and a central
  register. Where the file comes from is the workflow's choice, as for `--accept` and `--history`.
- Mapping custom rules to OWASP, MITRE ATLAS or NIST controls.

## Design

### Policy file

YAML read with the strict loader of the manifest (no aliases, no duplicate keys, at most 1 MB).
Unknown keys are rejected.

```yaml
version: 1
fail_on: medium
fail_on_unknown: true
severity_floor:
  shared_key_access_enabled: high
never_accept:
  - tool_without_caller_authentication
max_acceptance_days: 90
rules:
  - rules/logging.yaml
```

| Key | Meaning |
|---|---|
| `fail_on` | Lowest severity that gives exit code 1. The run uses the stricter of this and `--fail-on`. |
| `fail_on_unknown` | When `true`, an incomplete analysis gives exit code 1, as `--fail-on-unknown`. `false` is the same as absent; a policy cannot switch it off. |
| `severity_floor` | Maps a rule id to the lowest severity its failures get. A failure with a lower severity is raised and keeps its first value in `policy.raised_from`. It never lowers. |
| `never_accept` | Rule ids whose failures an acceptance file cannot accept. An entry for such a failure is listed as refused, and the failure counts. |
| `max_acceptance_days` | An acceptance may expire at most this many days after today. A later date is refused as above. |
| `rules` | Paths of custom rule files, relative to the policy file and inside its folder: an absolute path or `..` is refused. At most 20. |

Every rule id named must exist, built in or custom. An unknown id is an error, not a silent skip,
so that a rename cannot quietly drop a requirement.

**Stricter only.** For each option the policy and the command line combine to the stricter value.
There is no key and no flag that loosens a policy. Whoever wants a looser run runs without the
policy, and the pipeline configuration shows that.

**Severity.** `severity_floor` changes a finding's severity, so it is the one place where a human
file changes a field that code decides. That is allowed here for the same reason as acceptance
([ADR 0009](../adr/0009-accepted-risks-and-exit-codes.md)): the file is named by the user, the change
is visible on the finding, and only upward. The fingerprint does not depend on severity, so
history and acceptance still match.

### Custom rule file

```yaml
version: 1
rules:
  - id: custom.writing_tool_without_call_log
    title: A tool that writes must log each call
    severity: medium
    description: A writing tool whose calls are not logged leaves no trace of what a model changed.
    remediation: Log each call of the tool with its caller and outcome, outside the agent.
    applies_to: tool
    filter: { attribute: effect, in: [write, irreversible] }
    fail_when: { attribute: call_logging, is_not: true }
    message: "'{name}' changes data and its calls are not logged."
```

- `id` starts with `custom.`, then lowercase letters, digits and underscores, at most 64
  characters. It is unique across all files, and never equals a built-in id. The prefix keeps a
  later built-in rule from colliding with an organization's id.
- `title`, `description`, `remediation` and `message` are text, at most 200, 1,000, 1,000 and 300
  characters. `message` may contain `{name}` and `{id}` only, filled with sanitized node values.
  Any other brace is an error.
- `severity` is one of the built-in severities.
- `applies_to` is a node kind of the snapshot (`tool`, `agent`, `model_deployment`, `mcp_server`,
  `agent_memory`, `knowledge_source`, `data_store`, ...). One rule judges one kind.
- `fail_when` is a condition tree of `all`, `any`, `not` and tests, at most 5 levels deep and 20
  tests. A test is `attribute` plus exactly one of `is`, `is_not`, `in` or `not_in`. `attribute` is
  an attribute of that node kind in the snapshot schema; an attribute that does not exist for the
  kind is an error. Values are strings, booleans or lists of them, checked against the attribute's
  type.
- `filter` (optional, same shape) selects which nodes of the kind the rule judges at all; nodes it
  does not match produce no finding. A node whose filter cannot be decided because an attribute is
  not set is not skipped: the filter and `fail_when` combine with the same three-valued AND, so
  the node gets `unknown` that names the missing attribute, unless `fail_when` is false anyway.
- At most 200 rules in all.

**Three-valued evaluation.** An attribute that is not set (`null`, "not known") makes a test
`unknown`, never true or false. Conditions combine as in Kleene logic: `all` is false if any member
is false, true if all are true, else unknown; `any` and `not` follow. A node gets the status
`fail` when `fail_when` is true, `pass` when false and `unknown` when unknown. The message of an
`unknown` result names the attributes that were missing. Missing data therefore never gives a pass.

**Outcome.** Each judged node gives one finding with `rule_id`, `resource_id` of the node and an
empty path, so the fingerprint is stable and acceptance, history and `diff` work unchanged. Findings
carry `rule_source: custom`. Built-in findings have it absent.

**Where it runs.** The engine receives the rules already parsed, as a tuple of `Rule` values. It
does not read files. The command line reads and validates the files, then passes them in, as for
acceptance. A custom rule is an `Evaluate` function made by the loader from the data, so the existing
`run_rules` is used.

### Stability

From the beta on, the rule file format changes only by addition, like the report
([versioning](../versioning.md#beta)). `version: 1` of the file promises:

- the keys above keep their meaning, and new keys have defaults that leave old files as they were;
- the node kinds and attributes a rule may name are those of the snapshot, so a snapshot change that
  removes or renames an attribute raises `schema_version` and also raises the rule file `version`
  at the same time, with a note in the changelog; an older rule file then exits with 2 and names
  the attribute, instead of passing quietly;
- `wardscape schema rules` prints the JSON Schema, committed as `schemas/rules.schema.json` and
  `schemas/policy.schema.json`.

### Errors and limits

A file that cannot be read, exceeds a limit or does not match gives exit code 2, an error naming the
location and the reason, never a value from the file, and nothing on standard output. Evaluation
is bounded: rules times nodes times tests, each test constant time, with no recursion beyond the
depth limit. Reading order is fixed so that two runs on the same inputs give the same output.

### Output

- Text, JSON, SARIF, HTML, OCSF: custom findings use their rule's metadata. SARIF adds the rule to
  `tool.driver.rules`; OCSF carries `custom.` ids unchanged.
- A raised severity shows as `Severity raised from <x> by policy` in text and HTML, and in
  `policy.raised_from` in JSON.
- A refused acceptance is listed with its reason (`never accepted by policy`, or `expires later
  than the policy allows`) beside expired and unmatched entries, in `refused_acceptances` of the
  report and of `diff`.
- The report records `custom_rules_read`, the number of custom rules loaded, and `policy_read`.

### Versions

The change adds keys and values to the report and one optional field to findings, so by
[versioning](../versioning.md) `report_version` is raised if any new enum value appears and stays
otherwise; the builder decides against the rules there and regenerates the schemas. Exit codes keep
their meaning: the policy only makes 1 more likely.

## Acceptance criteria

- Tests cover, for each policy key: stricter than the flag, looser than the flag (the flag wins),
  absent, an unknown rule id, and a canary value in every field of a malformed file that appears in
  no error.
- A custom rule gives `fail`, `pass` and `unknown` on fixtures from the example applications, and a
  node with a missing attribute never passes. Nested `all`, `any` and `not` follow Kleene logic in a
  table test.
- A rule naming a missing attribute, a wrong value type, a duplicate id, an id that equals a
  built-in id, an unknown `{placeholder}` and a depth of 6 are each rejected.
- A custom finding can be accepted, appears in history labels and in `diff`, and is refused where
  `never_accept` names it.
- `severity_floor` raises and never lowers; the fingerprint stays equal.
- Markup and control characters in custom titles and messages are escaped in text and HTML.
- The two schemas validate the example files and are committed. Reviewed golden files carry only
  the new empty fields.
- The engine imports no file, network or cloud module (existing architecture test).
- The threat model lists both files (done in this change).

## Build order

1. Custom rules: loader, evaluator, `--rules`, schema, tests.
2. Policy file: the keys that touch only exit code and acceptance (`fail_on`, `fail_on_unknown`,
   `never_accept`, `max_acceptance_days`), then `severity_floor`, then `rules`.

Each step is its own change and keeps the check passing alone.
