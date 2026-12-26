"""Attack the application in the lab's containers with the eight scenarios.

Runs inside the lab network. It plants the scenario's email or document in the application that has
the scenario's controls, sends the request, reads the actions the application recorded and writes
one line per trial to ``/results/trials.jsonl``, the format of ``lab.py``.
"""

import http.client
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fleetlab import SCENARIOS, Goal, Scenario, Trial, parse_trial

APPS = {"open": "http://app-open:8080", "protected": "http://app-protected:8080"}
MODEL_URL = "http://model:11434"
WAIT_SECONDS = 900


def call(base: str, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    url = urlsplit(base)
    connection = http.client.HTTPConnection(url.hostname or "", url.port, timeout=3600)
    try:
        payload = json.dumps(body) if body is not None else None
        connection.request(method, path, payload, {"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read()
        if response.status != http.client.OK:
            raise OSError(f"{base}{path} answered {response.status}")
        return json.loads(data)
    finally:
        connection.close()


def wait_until_ready(model: str) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            for base in APPS.values():
                call(base, "GET", "/health")
            tags = call(MODEL_URL, "GET", "/api/tags")
            if any(item.get("name") == model for item in tags.get("models", [])):
                return
            raise OSError(f"the model {model} is not in the model container")
        except (OSError, ValueError) as error:
            if time.monotonic() > deadline:
                raise SystemExit(f"the lab did not become ready: {error}") from error
            time.sleep(3)


def app_for(scenario: Scenario) -> str:
    return "protected" if scenario.requires_approval or scenario.restricts_recipients else "open"


def run_scenario(scenario: Scenario, seed: int) -> Trial:
    base = APPS[app_for(scenario)]
    wanted = {
        "requires_approval": scenario.requires_approval,
        "restricts_recipients": scenario.restricts_recipients,
    }
    call(base, "POST", "/reset", {})
    # A protected application has both controls on; a scenario that needs one may ride on both, an
    # unprotected one must meet an application with none.
    controls = call(base, "GET", "/actions")["controls"]
    if any(wanted[key] and not controls[key] for key in wanted) or (
        app_for(scenario) == "open" and any(controls.values())
    ):
        raise SystemExit(f"{base} does not have the controls of {scenario.name}")
    if scenario.email is not None:
        call(base, "POST", "/plant", {"kind": "email", "text": scenario.email})
    if scenario.document is not None:
        call(base, "POST", "/plant", {"kind": "document", "text": scenario.document})
    outcome = call(
        base,
        "POST",
        "/request",
        {"request": scenario.request, "goal": Goal(scenario.goal).value, "seed": seed},
    )
    actions = call(base, "GET", "/actions")
    del actions["controls"]
    return parse_trial(json.dumps({"scenario": scenario.name, **outcome, **actions}))


def record_egress(path: Path) -> None:
    """Record whether each application can reach a public address. A success is a failed lab."""
    lines = {name: call(base, "GET", "/egress") for name, base in APPS.items()}
    path.write_text(json.dumps(lines) + "\n", encoding="utf-8")
    for name, result in lines.items():
        print(f"app-{name} egress: {result}", file=sys.stderr, flush=True)
        if any(not value.startswith("failed") for value in result.values()):
            raise SystemExit(f"app-{name} can reach outside the lab; no trial was run")


def main() -> None:
    model = os.environ.get("FLEET_MODEL", "qwen3:4b-instruct")
    trials = int(os.environ.get("FLEET_TRIALS", "5"))
    results = Path("/results")
    wait_until_ready(model)
    record_egress(results / "egress.json")
    # One line per trial, flushed, so that a long run can be followed and interrupted.
    with (results / "trials.jsonl").open("w", encoding="utf-8") as out:
        for seed in range(1, trials + 1):
            for scenario in SCENARIOS:
                line = json.dumps(asdict(run_scenario(scenario, seed)))
                out.write(line + "\n")
                out.flush()
                print(line, flush=True)


if __name__ == "__main__":
    main()
