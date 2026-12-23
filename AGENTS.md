# AGENTS.md

Technical rules for coding agents and contributors. Setup, commit format and the steps for adding a
rule are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Check every change

```console
$ uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest
```

Commit only when all four pass. Use `uv run python`, not the system Python.

## Structure

| Path | Purpose |
|---|---|
| `src/wardscape/model/` | Snapshot, findings and evidence |
| `src/wardscape/collectors/` | Read files and turn them into models |
| `src/wardscape/graph/`, `checks/` | Find paths and evaluate rules |
| `src/wardscape/engine.py` | Turns a snapshot into a report |
| `src/wardscape/reporting/` | Text, SARIF and HTML output |
| `examples/fleet-finance/` | Fictional application and the lab that attacks it |

## Rules that must hold

- The engine does not access files, networks or cloud SDKs.
- Code decides findings deterministically. A language model never does.
- Missing data gives `unknown`, never `pass`.
- Evidence from attack tests never changes the status or severity of a finding, or the exit code.
- Never collect prompts, document contents or secrets. Error messages must not repeat input values.
- Treat all collected text as untrusted. Pass it through `sanitize` and keep HTML escaping on.
- Attack tests use fake systems and harmless canary values, and run only locally.
- Do not weaken a test or regenerate a golden file just to make a check pass. Review the difference.

## Where decisions go

- **Vision:** [docs/vision.md](docs/vision.md) states the purpose, principles and what 1.0 means.
- **TODO:** [TODO.md](TODO.md) lists the open tasks of the current phase.
- **Roadmap:** [docs/roadmap.md](docs/roadmap.md) describes direction, not dates.
- **Specification:** Before coding a large change, write about half a page in
  `docs/specs/<topic>.md`: problem, scope, what is out of scope, design and acceptance criteria. A
  change is large if it adds a component, a file format or an external dependency. Smaller changes
  need only a good commit message.
- **Architecture decision:** Record choices that are costly to reverse in `docs/adr/`.
- **Threat model:** Update `docs/threat-model/` when a change adds an input, network access or a
  test against a running system.
