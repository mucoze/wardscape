# 0008: Agent posture core, command line first

Status: accepted

## Context

Commercial AI-SPM products cover many areas: discovery of AI services, model files, shadow AI, and
a server with a dashboard. Open tools each cover one layer. wardscape is a small project whose
strength is finding attack paths through agents while reading metadata only. Its goal is to become
an open standard, which needs a clear scope more than breadth.

## Decision

- **Scope.** wardscape covers the agent posture core: inventory of agents and what they can reach,
  attack paths, weak settings and ranked fixes. Other areas come in through imports of other
  tools' results and exports to standard formats.
- **Shape.** wardscape stays a command-line tool that runs locally and in CI. History is kept as
  files. Whether to build a server is decided after release 1.0.

## Consequences

- The metadata-only rule holds, because shadow AI discovery and model scanning would need network
  logs and files.
- Teams still run Prowler, garak or PyRIT, and model scanners beside wardscape.
- There is no dashboard before 1.0, and nothing to host or secure.
- Adding a server or a wider scope later needs a new record that supersedes this one.
