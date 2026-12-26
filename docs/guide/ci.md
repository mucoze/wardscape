# Use it in CI: Action, diff and accepted risks

## GitHub Action

The repository's `action.yml` is a composite action. It installs wardscape from the checkout of the
tag or commit that your `uses:` line names, with the dependencies and build backend listed with
hashes in `action/requirements.txt` and `action/build-requirements.txt`, then runs `wardscape scan`
on each file you list. The package index is its only network access, and wardscape itself is never
taken from it. It needs a Linux or macOS runner with Python 3.12 or newer (`ubuntu-latest` has it;
otherwise run `actions/setup-python` first).

```yaml
- uses: mucoze/wardscape@v0.2.1
  with:
    paths: wardscape.yaml
    format: sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: wardscape-results
```

Inputs: `paths` (one file per line), `format`, `output-dir` (default `wardscape-results`), `fail-on`, `fail-on-unknown`, `evidence`, `prowler`
and `accept`, which work as the options of `wardscape scan`. `fail-on-unknown` takes `true` or
`false`. Reports other than `text` are written
to `output-dir`, one file per scanned file. Every file is scanned before the step fails. Pin the
`uses:` line to a commit to pin the action itself.

To list what an application is made of instead, `wardscape bom wardscape.yaml` writes a CycloneDX 1.6
AI bill of materials. It holds names and settings, no findings.

Reports describe weaknesses in your architecture, so control who can read them.

## Compare with the main branch

To block only new problems, compare the main branch with the proposed change:

```console
$ uv run wardscape diff main.yaml wardscape.yaml --fail-on high
```

A failure counts as resolved only if its rule now passes. Removed resources and missing information
are listed separately.

## Accept a risk

If you cannot fix a failure yet, list it in a file that you review with your code. Each entry names
one finding by its fingerprint, with an owner, a reason and an expiry date:

```yaml
version: 1
accepted:
  - fingerprint: "46985a870711215e6b1f61a097b07332"
    owner: platform-security
    reason: Audit logging ships with the audit platform.
    expires: 2026-09-30
```

```console
$ uv run wardscape scan wardscape.yaml --fail-on high --accept accepted-risks.yaml
```

An accepted failure keeps its status `fail` and its severity. Every format still lists it and counts
it as accepted, and SARIF marks it with a suppression. It does not count towards `--fail-on`, in
`scan` or `diff`, until the end of its expiry date. After that the failure counts again and the
entry is reported as expired. An entry that matches no failing finding is reported as unmatched. It
does not change the exit code. Unknown results cannot be accepted. A file that is malformed gives
exit code 2. Quote the fingerprint, because YAML reads a fingerprint of only digits as a number.
See [the specification](../specs/accepted-risks.md) and
[ADR 0009](../adr/0009-accepted-risks-and-exit-codes.md).
