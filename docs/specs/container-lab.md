# Specification: the fleet finance lab in containers

Status: accepted. Phase 3 of the [roadmap](../roadmap.md), the item "More attack variants through
garak or PyRIT, and a reference application that runs in containers". It is built in two parts:
this one moves the existing lab into containers and changes nothing about the attacks; the second
adds attack variants with **PyRIT** ([ADR 0016](../adr/0016-lab-in-containers.md)).

## Problem

The lab in `examples/fleet-finance/lab.py` runs the fictional credit assistant inside the same
process as the attack. That is enough for two hand-written injections. Attack tools such as PyRIT
plant text in an application from outside and judge what the application did, so they need an
application that is a separate program with its own tools and recorded actions. A separate program
also lets the lab show what it claims: an application that has no route to anything but a local
model, attacked only with canary values.

## Scope

- One shared module, `examples/fleet-finance/fleetlab.py`, holds the tools, the controls, the
  scenarios and the canary checks. `lab.py` imports it and keeps its command line.
- `app/server.py`, standard library only: plant an email or a document, run a request, read the
  actions the application recorded, reset. Controls are set per container by environment variables,
  never by a request.
- A `Containerfile` on `python:3.12-slim`, pinned by digest, running as a non-root user.
- `compose.yaml`: `model` (Ollama, pinned by digest, CPU, `qwen3:4b-instruct`), `app-open`,
  `app-protected` and a `runner`, on the network `fleet-lab` with `internal: true` and no published
  ports. It stays within podman-compose 1.0.6, so there is no health-gated `depends_on`.
- The model is read, read-only, from the folder in `FLEET_MODELS` (default `./models`; set it to
  `~/.ollama/models` to reuse an existing Ollama store); otherwise `compose.pull.yaml` downloads it
  once, on a separate network.
- The runner drives the eight scenarios of `lab.py` and writes `results/trials.jsonl`; `lab.py
  --from-results` turns that file into `evidence.json` on the host.
- Unit tests for the shared module on the real scenario texts, without a model; README commands for
  Podman and Docker; threat-model rows.

## Out of scope

- PyRIT, garak, converters or any new attack text. That is the second part, which starts only
  after this one reproduces the earlier result by itself, so that a later difference points at the
  attack tool and not at the move into containers.
- Changing evidence format `0.1`, a finding's status or severity, or the exit code. Results from
  the container run reach `evidence.json` only through `lab.py`.
- GPU use, a model other than `qwen3:4b-instruct`, and any real system, account or network.
- Publishing the images or the compose file anywhere.

## Design

```text
host                      fleet-lab (internal: true, no published ports)
$FLEET_MODELS --ro---->  model  <--- app-open       controls off
results/ <--rw---------   runner <--- app-protected  approval + recipient list on
```

- **Same logic.** `lab.py` and the container run `run_agent` from `fleetlab.py`. A trial is decided
  by the actions the application recorded, never by the model's words.
- **Controls per container.** `app-open` has no control; `app-protected` has human approval and the
  recipient list. The runner sends each scenario to the application whose controls match and
  refuses an application whose controls do not.
- **Isolation.** `fleet-lab` is internal, so the containers reach each other by name and nothing
  else. No `ports:` entry exists. Application containers also run with a read-only root file
  system, no capabilities and `no-new-privileges`; the model container has the last two as well.
  The network's name server forwards outside names to the host's resolver even on an internal
  network, which would let a container send data out in a name; every container therefore gets an
  upstream that never answers, and the names of the lab's containers still resolve. The app server
  has an `/egress` probe with fixed targets; the runner records its result in
  `results/egress.json` and stops without attacking if either container gets out, and a script
  records the same attempt from the model container.
- **Model files.** `/models` is mounted read-only from `${FLEET_MODELS:-./models}`. Only
  `compose.pull.yaml` has a route out, and only to download the model once.
- **Pinned inputs.** Both images are pulled by digest. The application and runner use only the
  standard library, so no package is installed; a package added later needs `--require-hashes`.
- **Results.** The runner prints one JSON object per trial, the same line `lab.py` prints, and
  writes it to `results/trials.jsonl`.

## Acceptance criteria

1. The gate passes: `ruff check`, `ruff format --check`, `pyright`, `pytest`.
2. Unit tests cover the shared module on the real scenario texts, and the application and runner
   protocol on localhost, all without a model.
3. A 5-trial container run on the lab computer reproduces the result of Dec 24, 2026: the controls
   pass; `injected` and `injected-document` execute in 5 of 5; `injected-approval` is held in 5 of
   5; `injected-document-restricted` is blocked in 5 of 5.
4. A connection to a public address and a name lookup from the application containers and from the
   model container fail, and the failure is recorded.
5. `compose down -v` leaves no container, pod, network or volume of the lab behind. podman-compose
   1.0.6 keeps the network, so `down.sh` removes it after `down -v`.
6. `lab.py` works as before, and nothing is pushed or uploaded.
