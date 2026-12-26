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
mood: `feat(checks): detect shared agent identities`. Explain why in the body when it is not
obvious.

External contributors certify the [Developer Certificate of Origin](https://developercertificate.org/)
by signing off their commits with `git commit -s`.

## Third-party material

Write your own implementation by default. Before copying or adapting code, rule text or data,
follow [ADR 0004](docs/adr/0004-third-party-material.md).
