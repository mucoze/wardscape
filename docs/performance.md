# Performance

This page records how long wardscape takes to scan large snapshots and how much memory the scan
needs. It answers the question in [ADR 0002](adr/0002-in-memory-graph.md): does the in-memory graph
stay within budget at realistic sizes?

## Method

`scripts/measure.py` builds snapshots at each size. Each agent is a copy of the vulnerable
fleet-finance example: its own identity, two untrusted inputs, a knowledge index, three tools, a
data store, a business system, a destination and a user group. Models are shared, one per 100
agents. The snapshots use `schema_version` 0.8 and pass the same validation as any snapshot file
when the scan loads them.

Each measurement runs in a separate process, so the peak memory is the resident memory of that
scan alone. A scan is load, analysis and rendering of one output format (`text`, `json`, `sarif`
or `html`). Loading, analysis and rendering are timed separately. The wall time of the process
startup, the command line and writing the output to disk are not included.

The script is not part of the per-change gate. The largest size takes several minutes.

## Budgets

These budgets were set before the first measurement and were not changed afterwards. A size that
misses a budget becomes a fix task rather than a tuning exercise here.

| Agents | Scan time per format | Peak memory per process |
|---:|---:|---:|
| 100 | 10 s | 256 MiB |
| 1,000 | 60 s | 1,024 MiB |
| 5,000 | 300 s | 2,048 MiB |

## Machine and runtime

- Machine: a Linux computer with an AMD Ryzen 9 9955HX (16 cores, 32 threads), 62 GiB of memory,
  kernel 7.0.0-44-generic.
- Python: 3.12.3 (CPython, GCC 13.3.0), run through `uv`.
- Each scan ran in its own process on one processor.

## Results

The script ran twice in full (two repeats per format in each run). Each cell shows run 1 and then
run 2. Peak memory is in MiB. Every size is within its budget.

| agents | resources | format | scan s, run 1 / run 2 | peak MiB, run 1 / run 2 |
|---:|---:|---|---:|---:|
| 100 | 1,202 | text | 0.09 / 0.09 | 63 / 63 |
| 100 | 1,202 | json | 0.05 / 0.06 | 64 / 63 |
| 100 | 1,202 | sarif | 0.12 / 0.12 | 64 / 65 |
| 100 | 1,202 | html | 0.11 / 0.10 | 63 / 63 |
| 1,000 | 12,011 | text | 1.18 / 1.19 | 212 / 212 |
| 1,000 | 12,011 | json | 0.87 / 0.88 | 203 / 203 |
| 1,000 | 12,011 | sarif | 1.47 / 1.47 | 219 / 219 |
| 1,000 | 12,011 | html | 1.31 / 1.31 | 204 / 205 |
| 5,000 | 60,051 | text | 9.75 / 9.53 | 872 / 871 |
| 5,000 | 60,051 | json | 8.03 / 8.15 | 807 / 805 |
| 5,000 | 60,051 | sarif | 11.71 / 11.94 | 910 / 910 |
| 5,000 | 60,051 | html | 10.38 / 10.23 | 813 / 812 |

The two runs agree within about 3% on every scan time, and within 2 MiB on every peak.

In the 5,000-agent scan, loading takes about 0.4 s, and analysis about 7 s. Analysis at 1,000
agents takes about 0.7 s. Going from 1,000 to 5,000 agents multiplies the analysis time by about
10, which is more than the fivefold growth in agents, so the growth is superlinear. This document
does not profile the cause; it is the first thing to check if the 5,000 size stops meeting its
budget.

## Reproduce

```console
$ uv run python scripts/measure.py --sizes 100 1000 5000 --repeat 2 --output results.json
```

The command prints a Markdown table with one row per run and format, and a verdict against the
budgets. `--workdir` keeps the generated snapshots and the error logs.

## Limits

- The estate repeats one example shape. Real estates may have more shared resources, which can
  change the cost of path search.
- The sizes stop at 5,000 agents. The result does not say where the in-memory graph breaks.
- Collecting from AWS is not measured here. It depends on the network and the account, not on the
  scan.
