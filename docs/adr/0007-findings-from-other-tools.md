# 0007: Findings from other tools are context

Status: accepted

## Context

Other scanners, starting with Prowler, report configuration problems on the same resources that
wardscape places on attack paths. Showing their results next to wardscape's findings saves teams
from comparing two reports. Their rules, however, are not wardscape's: a check with a similar name
can test something slightly different, and a results file can be edited by anyone who handles it.

## Decision

- Results from other tools are attached to the report as context. They never change the status or
  severity of a wardscape finding, or the exit code.
- A result is attached to a resource only when an exact identifier, such as an ARN, matches it.
- Only identifiers, statuses, severities and check titles are kept; details that can repeat
  resource values are dropped.
- Turning a result of another tool into a fact of the snapshot needs its own specification that
  reviews what the check tests.

## Consequences

- Findings stay deterministic and depend only on the snapshot.
- A forged or outdated results file can add misleading context but cannot hide a failure.
- A team that wants a Prowler failure to block a release must use Prowler's own exit code.
