# Specification: show Prowler findings next to the resources of a snapshot

Status: accepted.

## Problem

Many teams already scan their AWS accounts with Prowler. Its results cover configuration that
wardscape does not check, such as encryption, public buckets and IAM policies, and some that it
does, such as agents without a guardrail. Today a team reads the two reports separately and has to
work out which Prowler finding concerns a resource on a wardscape path.

## Scope

- An option `--prowler FILE` for `wardscape scan`, which may be repeated, for example once per
  region. A file is the JSON-OCSF output of Prowler: a JSON array of detection findings.
- Matching each Prowler finding to a resource of the snapshot, and showing it in every output
  format except SARIF.

## Out of scope

- Changing the status, severity or exit code of a wardscape finding. Prowler findings are context,
  like attack test evidence (ADR 0005). ADR 0007 records this.
- Turning a Prowler result into a fact of the snapshot, for example a public S3 bucket into an
  untrusted input. Each such mapping needs its own review and specification.
- Other Prowler providers than AWS, other formats than JSON-OCSF, and other tools.
- SARIF output and `wardscape diff`.

## Design

1. **Reading.** The file is at most 100 MB. Duplicate keys are rejected. The reader keeps, from each
   finding, only `metadata.event_code` (the Prowler check id), `status_code` (`PASS`, `FAIL` or
   `MANUAL`), `status` (`Suppressed` means muted), `severity`, `finding_info.title` and the `uid` of
   each entry in `resources`. It never keeps `status_detail`, `message`, `resources[].data`,
   labels, remediation text or account ids, because they can hold resource-specific values. A
   finding without a check id or a status is an error that names its position in the file, not
   its content.
2. **Matching.** A resource matches a node of the snapshot by its ARN:

   | ARN | Node |
   |---|---|
   | `arn:aws:bedrock:…:agent/<id>` | `agent/<region>/<id>` |
   | `arn:aws:bedrock:…:knowledge-base/<id>` | `index/<region>/<id>` |
   | `arn:aws:iam::…:role/…/<name>` | `identity/<name>` |
   | `arn:aws:s3:::<name>` | `store/<name>` |

   These are the ids that the account collector gives. A snapshot from a template or a manifest
   uses other keys, so its resources match only if the manifest uses the AWS ids. A finding whose
   resources match no node is counted, not listed.
3. **Report.** The report gains `external_findings`: for each matched result, the source
   `prowler`, the check id, status, severity, title and node id. The report version becomes 0.5.
   - Text and HTML list `FAIL` and `MANUAL` results under each wardscape finding whose resource or
     path contains the node, and once more in a section of their own. `PASS` and muted results are
     only counted.
   - JSON contains all matched results.
   - A summary line gives the number of results read, matched and unmatched.
4. **Untrusted input.** A forged file can add or hide context but cannot change a status, a severity
   or the exit code. Titles and ids are untrusted text and are escaped like names.

## Decisions

- A Prowler `FAIL` is not a fact of the snapshot. Each such mapping needs its own specification.
- `PASS` results are counted, not listed, in text and HTML, to keep the report short.

## Acceptance criteria

- [x] A fixture written for this project, with the fields of item 1, attaches results to an agent,
      a role, a knowledge base and a bucket of a snapshot from the account collector.
- [x] Unmatched, `PASS` and muted results are counted and not listed in text or HTML.
- [x] Canary values in every dropped field appear in no output.
- [x] Malformed files, duplicate keys and files over the size limit exit with 2 and an error that
      repeats no value.
- [x] Status, severity and exit code are the same with and without `--prowler`. The golden reports
      change only by the new empty `external_findings` field and the report version.
- [x] The README, the threat model, ADR 0007 and the roadmap are updated.

## Sources

The output structure was checked on 2026-12-22 in `prowler/lib/outputs/ocsf/ocsf.py` of the Prowler
repository (Apache-2.0). No Prowler code, check logic or metadata text is copied; check ids are
kept as references (ADR 0004).
