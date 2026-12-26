# 0015: Write organization policy and custom rules as data, never as code

Status: proposed

## Context

Organizations want one policy for many repositories and rules for their own conventions
([specification](../specs/policy-and-custom-rules.md)). A rule API could be a Python plugin, which
is expressive, or a data file with a small condition language, which is limited.

wardscape scans files that may come from an untrusted pull request, runs in other projects' CI with
their credentials, and promises that code decides findings deterministically and that the engine
touches no files, networks or cloud SDKs. A policy file also sits beside the acceptance file
([0009](0009-accepted-risks-and-exit-codes.md)): whoever edits it can change a pipeline's result.

## Decision

- Custom rules are YAML data: a node kind, an optional filter and a condition tree of tests on
  snapshot attributes. No code, no regular expressions, no imports, no expression language.
- Evaluation is three-valued. A missing attribute gives `unknown`, never `pass`.
- Custom rule ids carry the prefix `custom.`. They never replace or disable a built-in rule.
- The policy file is a one-way ratchet. It can raise the exit-code bar, refuse acceptances and
  raise severities. It cannot disable a rule, lower a severity, accept a failure or lower a
  threshold set elsewhere. The stricter of the policy and the command line wins.
- Both files are read only when the user names them with `--policy` or `--rules`, or when a named
  policy lists them. wardscape never searches for them, and fetches nothing over the network.
- The command line reads the files and gives the engine parsed rules. The engine stays free of files.
- The format has a published schema, and from the beta on changes only by addition.

## Consequences

- A rule file cannot run anything, steal credentials, hang on a hostile pattern or make the same
  input give different findings on two machines. The cost is expressiveness: rules over a path
  between nodes, text matching and comparisons across nodes are not possible in the first version.
  Teams that need them ask for a new built-in rule or a new test operator, which is reviewed and
  tested in this repository.
- Python plugins stay possible later. Adding them would need a new decision with its own threat
  model, because they would run code in the process that holds the scanned project's secrets.
- A policy that only tightens makes a policy mistake fail safe. It also means a team cannot use it
  to grant itself an exception; the existing acceptance file does that, with an owner and an expiry.
- Anyone who can edit the policy or a rule file can make a pipeline stricter, or add a rule that
  never fails. Teams protect them as they protect the pipeline configuration, for example with code
  owners. The files are not signed.
- A raised severity is a human change to a field that code normally decides. It is visible on the
  finding with its first value, and the fingerprint ignores it.
- Renaming a snapshot attribute now also breaks custom rules. The format rules in the specification
  make that an error and not a silent pass.
