# TODO

Open tasks for phase 1 of the [roadmap](docs/roadmap.md), "Alpha 0.2 release". `[spec]` marks a task
that needs a specification first (see [AGENTS.md](AGENTS.md)).

## Collection

- [x] Run `collect bedrock` on a real account and compare with a manual count (needs a real AWS account). Checked with runs on the sandbox AWS account in eu-north-1; the manual count was not needed for the alpha.
- [x] Read IAM policies of agent and Lambda roles `[spec]`
- [x] Read model invocation and agent trace logging
- [x] Collect Bedrock AgentCore runtimes, gateways and targets `[spec]`
- [x] Read several regions in one run
- [x] Link harness-backed runtimes to the tools of their gateways `[spec]`

## Rules and mappings

- [x] Map rules to the OWASP Top 10 for Agentic Applications (2026)
- [x] Map rules to MITRE ATLAS, after checking the data license
- [x] Map rules to the NIST AI RMF
- [x] Try every rule on a second realistic example application

## Output and policy

- [x] Accepted-risk file with owner, reason and expiry, still listed and counted `[spec]`
- [x] JSON Schema for the report and stable finding fingerprints
- [x] Measure run time and memory on a large snapshot (ADR 0002)

## Release and project

- [x] Versioning and deprecation policy for the command line, snapshot and report
- [x] `CHANGELOG.md`
- [x] Release workflow, prepared and not yet run; publishing is on hold
- [x] Code of conduct, governance and issue templates
- [ ] Enable private vulnerability reporting and protect `v*` tags with a ruleset

## Later phases

- Phase 2, agents everywhere: [roadmap](docs/roadmap.md#2-agents-everywhere)
- Phase 3, continuous posture: [roadmap](docs/roadmap.md#3-continuous-posture)
- Phase 4, version 1.0, an open specification: [roadmap](docs/roadmap.md#4-version-10-an-open-specification)
