# 0009: Let an owned, expiring acceptance change the exit code

Status: accepted

## Context

Findings are decided by code alone. Attack test evidence and results of other tools never change a
status, a severity or the exit code ([0005](0005-test-evidence.md),
[0007](0007-findings-from-other-tools.md)), because they come from machines, may be forged, and a
lucky run must not hide a failure.

Teams still need a pipeline that passes while a known failure is being fixed. Without a supported
way they raise the threshold or drop the check, which hides every failure of that kind.

## Decision

- An acceptance is a human decision, not a measurement. It is read only from a file that the user
  names with `--accept`; wardscape never looks for one.
- An acceptance changes the exit code and nothing else. A finding keeps its status `fail` and its
  severity, and every output lists it and counts it as accepted.
- An entry names one finding by fingerprint and carries an owner, a reason and an expiry date. After
  its date the failure counts again. An entry that matches nothing is reported.
- Only failures can be accepted. `unknown` results and gaps cannot, and `--fail-on-unknown` ignores
  acceptances.
- The engine stays free of files and clocks. The command line reads the file and the date and applies
  the acceptances to the finished report.

## Consequences

- The rule that evidence never affects the exit code still holds. The difference is that an
  acceptance is explicit, visible in the report, has a named owner and ends by itself.
- Anyone who can change the file can pass the pipeline. Teams protect it as they protect the
  pipeline configuration, for example with code owners. The file is not signed.
- Changing a rule id or resource id changes the fingerprint, so an entry then goes unmatched and the
  failure counts again. This fails safe.
- The date is the date of the computer that runs the command.
