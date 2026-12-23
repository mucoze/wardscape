# 0002: Analyze paths in an in-memory graph

Status: accepted

## Context

Path analysis needs a graph. A graph database adds a service to install, secure and upgrade.

## Decision

Use NetworkX in memory. Reverse `ingests` and `retrieves_from` when building the graph, because
content flows from the source to the reader. Report one shortest path for each combination of
input, agent, tool and target.

## Consequences

- The tool runs as a single command, including in CI.
- Reporting shortest paths avoids exponential path enumeration. Longer alternative routes between
  the same input and agent are not listed.
- Revisit this decision if measurements on realistic snapshots show that memory or run time is a
  problem.

## Measurements

The in-memory graph is confirmed up to 5,000 agents, about 60,000 resources. A full scan of each
output format takes at most about 12 s and peaks at about 910 MiB, inside the budgets in
[docs/performance.md](../performance.md). The graph is not the bottleneck at these sizes; analysis
time grows about tenfold from 1,000 to 5,000 agents, which is superlinear. The cause is not
profiled yet. The sizes above 5,000 agents are not measured, so this decision does not yet show
where the graph would break. Revisit it if a larger realistic estate misses a budget.
