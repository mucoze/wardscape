# Custom rules

`wardscape scan` and `wardscape diff` take `--rules FILE`, which may repeat. A rule file is data:
it runs nothing ([ADR 0015](../adr/0015-declarative-policy-and-custom-rules.md)). The full format
is in the [specification](../specs/policy-and-custom-rules.md); `wardscape schema rules` prints its
schema.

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

```console
$ uv run wardscape scan wardscape.yaml --rules custom-rules.yaml --fail-on medium
```

- `applies_to` is a node kind; `filter` picks which nodes of that kind the rule judges. A node
  whose filter cannot be decided, because an attribute is not set, gets the status `unknown` and
  names that attribute, unless `fail_when` is false anyway. `--fail-on-unknown` then catches it.
- `fail_when` joins tests with `all`, `any` and `not`, up to 5 levels and 20 tests. A test names an
  attribute of the node and one of `is`, `is_not`, `in`, `not_in`.
- An attribute that the snapshot does not set makes a test unknown. A node whose result stays
  unknown gets the status `unknown`, never `pass`.
- `id` starts with `custom.`. Custom failures can be accepted with `--accept` and appear in history
  and `diff` like any other.

## Organization policy

`--policy FILE` states one bar for many repositories. It can only make a run stricter: no key
disables a rule, lowers a severity or accepts a failure, and the stricter of the policy and the
command line wins. `wardscape schema policy` prints its schema.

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

- `severity_floor` raises a failure to the given severity and shows the first value. The
  fingerprint does not change, so history and acceptances still match.
- `never_accept` and `max_acceptance_days` refuse entries of the `--accept` file. A refused entry is
  listed, and its failure counts towards `--fail-on` again.
- Every rule id named must exist, so a renamed rule is an error and not a silent skip.
- Paths in `rules` stay inside the policy's folder. Protect the policy file as you protect the
  pipeline configuration, for example with code owners.
