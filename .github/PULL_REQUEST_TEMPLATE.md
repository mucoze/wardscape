## What and why

<!-- What does this change, and why? Link the issue if there is one. -->

## Checklist

- [ ] `uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest` passes
- [ ] New or changed behavior has a test, including the unknown case where data may be missing
- [ ] Changes to `tests/golden/` and `schemas/` are reviewed and explained above
- [ ] The change collects no prompts, document contents or secrets
- [ ] Copied or adapted third-party material follows ADR 0004 (`docs/adr/0004-third-party-material.md`)
- [ ] Commits follow `CONTRIBUTING.md`; external contributors sign off with `git commit -s`
