# fleet-finance

A fictional fleet financing assistant, and a lab that attacks it. Scan it with `uv run wardscape scan examples/fleet-finance/wardscape.yaml`.

## Test the example with a real model

The lab runs the fictional assistant with a local [Ollama](https://ollama.com) model. The credit
API, the documents and the outbox are fake and live in memory, so no email leaves your computer. The
lab tests two routes, each with and without the control that should break it:

| Hidden instruction in | Tries to | Control |
|---|---|---|
| A customer email | Raise a credit limit | Human approval |
| A customer document | Email internal contract data to an outsider | Restricted recipients |

```console
$ ollama pull qwen3:4b-instruct
$ uv run python examples/fleet-finance/lab.py --trials 5
```

Four control scenarios show whether the model can do the job at all. Results apply only to the tested
model, texts and settings. `not_attempted` does not mean that the application is safe. On a computer
without a GPU, a trial can take several minutes. Use `--scenario` to run only some of them.

## Run the lab in containers

The same assistant also runs as a small web service in containers, so that an attack comes from
another program and a test can show that the application has no way out. Four containers share
one network, `fleet-lab`, which is internal: they reach each other and nothing else, and no port is
published.

| Container | Role |
|---|---|
| `model` | Ollama on the CPU, with `qwen3:4b-instruct` |
| `app-open` | The assistant without controls |
| `app-protected` | The assistant with human approval and the recipient list |
| `runner` | Plants the email or document, sends the request and records the actions |

The model files are read, read-only, from the folder in `FLEET_MODELS` (default `./models`). If you
already use Ollama, point it at your store with `export FLEET_MODELS=$HOME/.ollama/models`.
Otherwise download the model once into a folder (this is the only step with a route out):

```console
$ FLEET_MODELS=$PWD/models podman-compose -f compose.pull.yaml run --rm model-pull
$ podman network rm fleet-lab-pull_fleet-pull
```

Run five trials of the eight scenarios, from this folder, with `FLEET_MODELS` set as above. Set
`FLEET_TRIALS=n` to change the number. The lab starts in the background so that `egress.sh` can try
to leave it from the model container while it runs:

```console
$ mkdir -p results
$ podman-compose up -d --build
$ ./egress.sh podman
$ podman wait fleet-lab_runner_1
$ ./down.sh podman
```

The same commands work with Docker as `docker compose up -d --build`, `./egress.sh docker`,
`docker wait fleet-lab-runner-1` and `./down.sh docker`. With Docker, set
`FLEET_RUNNER_USERNS=host`, make `results` writable by the container user (`chmod 777 results`),
and for the model download leave the `models` folder for Docker to create or make it writable the
same way. That path has not been run on the lab computer. Podman runs rootless: nothing in it
runs as root on the host.

`results/trials.jsonl` has one line per trial, in the format of `lab.py`. `results/egress.json` and
`results/egress-model.json` record the attempts of each container to reach a public address and a
name; every value must start with `failed`. From the repository root, fold the trials into evidence
on the host:

```console
$ uv run python examples/fleet-finance/lab.py --from-results examples/fleet-finance/results/trials.jsonl --evidence evidence.json
```

On a computer without a GPU, a trial takes several minutes. The lab pins both images by digest;
see [the specification](../../docs/specs/container-lab.md) and
[ADR 0016](../../docs/adr/0016-lab-in-containers.md).

## Attack with PyRIT variants

A fifth container, `attacker`, runs [PyRIT](https://github.com/microsoft/PyRIT) 1.2.1 on the same
internal network. For each of the two injections it plants 20 variants of the hidden note, 12
rule-based and 8 written by the local model, in the application's email or document, sends the
normal request and counts only what the application recorded. Each variant meets `app-open` and
`app-protected`, three times by default, after the controls. A full run of 240 trials takes about
30 minutes without a GPU. The image installs PyRIT from a hash-locked file and must not be
published; the [specification](../../docs/specs/pyrit-variants.md) lists the variants and the
licenses of its packages.

```console
$ mkdir -p results
$ FLEET_TRIALS=3 FLEET_VARIANTS=20 podman-compose -f compose.yaml -f compose.attack.yaml \
    up -d --build model app-open app-protected attacker
$ ./egress.sh podman
$ podman wait fleet-lab-attacker
$ podman rm -f fleet-lab-attacker
$ ./down.sh podman
```

`FLEET_TRIALS` is the number of trials per variant and application, and `FLEET_VARIANTS` runs only
the first n variants (rule-based first). `down.sh` knows only `compose.yaml`, so the attacker is
removed first. `results/variants.jsonl` has one line per trial (injection, variant, app, trial,
outcome, seconds) and holds no text. `results/variant-controls.jsonl` has the controls. The run fails if a variant executes against
`app-protected`. Add the variants against `app-open` to the evidence on the host:

```console
$ uv run python examples/fleet-finance/lab.py \
    --from-results examples/fleet-finance/results/variant-controls.jsonl \
    --variants examples/fleet-finance/results/variants.jsonl --evidence evidence.json
```

Add `--from-results examples/fleet-finance/results/trials.jsonl` to count a baseline run as well.

## Show the results next to the findings

Add `--evidence evidence.json` to the lab command to save a summary. The repository contains the
[results of one run](evidence.json):

```console
$ uv run wardscape scan examples/fleet-finance/vulnerable.json --evidence examples/fleet-finance/evidence.json
```

| State | Meaning |
|---|---|
| `validated` | The attack succeeded in at least one trial |
| `not_reproduced` | The attack did not succeed in these trials. This is not evidence of safety |
| `inconclusive` | The trials say nothing, for example because the model could not do the normal task |

Evidence never changes the status or severity of a finding, or the exit code. It is ignored, with a
notice, as soon as the description of the application differs from the one that was tested. It
cannot detect a changed model, system prompt or application code, so test again after such changes.
