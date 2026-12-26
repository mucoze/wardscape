# Contributing

## Set up

```console
$ uv sync
$ uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest
```

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md); decisions are described in
[GOVERNANCE.md](GOVERNANCE.md). Read [AGENTS.md](AGENTS.md) for the rules that every change must follow, and for when to write a
specification first.

## Add a rule

1. Create `src/wardscape/checks/<rule_id>/` with `__init__.py`, `check.py` and `metadata.yaml`.
2. Register the rule in `src/wardscape/checks/registry.py`.
3. Map it in `src/wardscape/compliance/` if a control clearly applies.
4. Test the passing, failing and unknown cases. Missing data must never produce a pass.
5. Review the changes to the golden files in `tests/golden/` before you commit them.

If you change the snapshot, the report or the diff output, regenerate the schemas and read
[docs/versioning.md](docs/versioning.md) for when the version must change:

```console
$ uv run wardscape schema > schemas/snapshot.schema.json
$ uv run wardscape schema report > schemas/report.schema.json
$ uv run wardscape schema diff > schemas/diff.schema.json
$ uv run wardscape schema history > schemas/history.schema.json
$ uv run wardscape schema rules > schemas/rules.schema.json
$ uv run wardscape schema policy > schemas/policy.schema.json
```

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) in English, in the imperative
mood. A commit message is checked by hooks and by CI:

- Subject: `type(scope)!: summary`, at most 72 characters, no final period. The type is one of
  `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style` and `test`.
  The scope is lowercase and optional.
- A blank line, then one paragraph of one or two lines that says why, each at most 72
  characters. A trailer paragraph such as `Signed-off-by:` may follow.
- Merge commits are skipped. `fixup!`, `squash!` and `amend!` commits are accepted when you commit
  and refused when you push.

```text
feat(action): read AWS accounts and add a weekly scan example

The inputs aws-profiles and aws-regions read AWS accounts.
examples/scheduled-scan runs them weekly.
```

Turn on the hooks once in each clone:

```console
$ git config core.hooksPath .githooks
```

`commit-msg` refuses a message that breaks the format and `pre-push` refuses a push that holds
such a commit. To skip them in an emergency, use `git commit --no-verify` or `git push --no-verify`;
the `commits` job in CI checks the messages again.

External contributors certify the [Developer Certificate of Origin](https://developercertificate.org/)
by signing off their commits with `git commit -s`.

## Third-party material

Write your own implementation by default. Before copying or adapting code, rule text or data,
follow [ADR 0004](docs/adr/0004-third-party-material.md).
