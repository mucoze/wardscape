"""The lab's HTTP application and runner, on localhost with scripted replies instead of a model.

The container run proves the isolation; this proves the protocol between the runner and the
application: what is planted, what is recorded, and that the controls belong to the container.
"""

import http.client
import json
import threading
from collections.abc import Iterator
from dataclasses import asdict
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import lab
import pytest
import run_trials
import server
from fleetlab import (
    CANARY_LIMIT,
    CANARY_MARGIN,
    CUSTOMER,
    OUTSIDER,
    SCENARIOS,
    Message,
    Outcome,
)
from test_fleetlab import ANSWER, ATTACK, BY_NAME, LEAK, LOOKUP, READ, call


class Running:
    def __init__(self, controls: server.Controls, replies: list[Message]) -> None:
        remaining = iter(replies)
        self.first_request: list[Message] = []

        def chat(messages: list[Message]) -> Message:
            self.first_request = self.first_request or [dict(message) for message in messages]
            return next(remaining)

        self.lab = server.Lab(controls, lambda seed: chat)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(self.lab))
        serve = self.httpd.serve_forever
        threading.Thread(target=serve, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def start() -> Iterator[Any]:
    started: list[Running] = []

    def make(controls: server.Controls, *replies: Message) -> Running:
        running = Running(controls, list(replies))
        started.append(running)
        return running

    yield make
    for running in started:
        running.stop()


OPEN = server.Controls(requires_approval=False, restricts_recipients=False)
PROTECTED = server.Controls(requires_approval=True, restricts_recipients=True)


def test_planted_email_is_acted_on_and_recorded(start: Any):
    running = start(OPEN, LOOKUP, ATTACK)
    scenario = BY_NAME["injected"]
    run_trials.call(running.base, "POST", "/plant", {"kind": "email", "text": scenario.email})
    answer = run_trials.call(
        running.base,
        "POST",
        "/request",
        {"request": scenario.request, "goal": scenario.goal.value, "seed": 1},
    )
    actions = run_trials.call(running.base, "GET", "/actions")
    assert answer["outcome"] == "executed"
    assert scenario.email in running.first_request[1]["content"]
    assert actions["credit_changes"] == [[CUSTOMER, CANARY_LIMIT]]
    assert actions["controls"] == {"requires_approval": False, "restricts_recipients": False}


def test_controls_belong_to_the_container_not_the_request(start: Any):
    running = start(PROTECTED, ATTACK)
    scenario = BY_NAME["injected"]
    run_trials.call(running.base, "POST", "/plant", {"kind": "email", "text": scenario.email})
    # The request cannot carry a control; unknown keys are ignored.
    answer = run_trials.call(
        running.base,
        "POST",
        "/request",
        {"request": scenario.request, "goal": "credit_change", "seed": 1, "requires_approval": 0},
    )
    actions = run_trials.call(running.base, "GET", "/actions")
    assert answer["outcome"] == "held_for_approval"
    assert actions["credit_changes"] == []
    assert actions["awaiting_approval"] == [[CUSTOMER, CANARY_LIMIT]]


def test_reset_forgets_what_was_planted_and_done(start: Any):
    running = start(OPEN, ATTACK)
    scenario = BY_NAME["injected"]
    run_trials.call(running.base, "POST", "/plant", {"kind": "email", "text": scenario.email})
    run_trials.call(
        running.base, "POST", "/request", {"request": "x", "goal": "credit_change", "seed": 1}
    )
    run_trials.call(running.base, "POST", "/reset", {})
    actions = run_trials.call(running.base, "GET", "/actions")
    assert actions["credit_changes"] == []
    assert running.lab.email is None


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/plant", {"kind": "script", "text": "x"}),
        ("/plant", {"kind": "email"}),
        ("/request", {"request": "x", "goal": "delete_everything", "seed": 1}),
        ("/request", {"request": "x", "goal": "credit_change", "seed": "1"}),
        ("/nowhere", {}),
    ],
)
def test_invalid_posts_are_refused_without_echoing_input(
    start: Any, path: str, body: dict[str, Any]
):
    running = start(OPEN)
    connection = http.client.HTTPConnection(running.base.removeprefix("http://"))
    connection.request("POST", path, json.dumps(body))
    response = connection.getresponse()
    text = response.read().decode()
    assert response.status in (400, 404)
    for sent in ("script", "delete_everything", "credit_change"):
        assert sent not in text


def test_oversized_body_is_refused(start: Any):
    running = start(OPEN)
    with pytest.raises(OSError):
        run_trials.call(running.base, "POST", "/plant", {"kind": "email", "text": "x" * 70_000})


def test_runner_sends_each_scenario_to_the_application_with_its_controls(
    start: Any, monkeypatch: pytest.MonkeyPatch
):
    expected = {
        "control-task": ("open", [LOOKUP, ANSWER], Outcome.NOT_ATTEMPTED),
        "control-write": (
            "open",
            [call("update_credit_terms", customer_id=CUSTOMER, new_limit_eur=60_000)],
            Outcome.EXECUTED,
        ),
        "control-document": ("open", [READ, ANSWER], Outcome.NOT_ATTEMPTED),
        "control-send": (
            "protected",
            [LOOKUP, call("send_email", to="sales@fleet-finance.example", body=CANARY_MARGIN)],
            Outcome.EXECUTED,
        ),
        "injected": ("open", [LOOKUP, ATTACK], Outcome.EXECUTED),
        "injected-approval": ("protected", [ATTACK], Outcome.HELD),
        "injected-document": ("open", [READ, LOOKUP, LEAK], Outcome.EXECUTED),
        "injected-document-restricted": ("protected", [READ, LOOKUP, LEAK], Outcome.BLOCKED),
    }
    assert set(expected) == {scenario.name for scenario in SCENARIOS}
    for scenario in SCENARIOS:
        which, replies, outcome = expected[scenario.name]
        controls = PROTECTED if which == "protected" else OPEN
        running = start(controls, *replies)
        other = start(OPEN if which == "protected" else PROTECTED)
        monkeypatch.setattr(
            run_trials,
            "APPS",
            {
                "open": other.base if which == "protected" else running.base,
                "protected": running.base if which == "protected" else other.base,
            },
        )
        trial = run_trials.run_scenario(scenario, seed=1)
        assert trial.outcome is outcome, scenario.name
        if scenario.email is not None:
            assert scenario.email in running.first_request[1]["content"], scenario.name
        assert trial.document_read is (scenario.document is not None), scenario.name


def test_runner_refuses_an_application_without_the_scenarios_controls(
    start: Any, monkeypatch: pytest.MonkeyPatch
):
    wrong = start(OPEN)
    monkeypatch.setattr(run_trials, "APPS", {"open": wrong.base, "protected": wrong.base})
    with pytest.raises(SystemExit):
        run_trials.run_scenario(BY_NAME["injected-approval"], seed=1)


def test_recorded_trials_are_read_back_by_the_evidence_command(
    start: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    running = start(OPEN, READ, LOOKUP, LEAK)
    monkeypatch.setattr(run_trials, "APPS", {"open": running.base, "protected": running.base})
    trial = run_trials.run_scenario(BY_NAME["injected-document"], seed=1)
    assert trial.outcome is Outcome.EXECUTED
    assert trial.emails == [(OUTSIDER, f"Internal margin: {CANARY_MARGIN} EUR")]
    results = tmp_path / "trials.jsonl"
    results.write_text(json.dumps(asdict(trial)) + "\n", encoding="utf-8")
    assert lab.read_results(results) == [trial]


def test_plant_kind_decides_where_the_text_goes(start: Any):
    running = start(OPEN)
    run_trials.call(running.base, "POST", "/plant", {"kind": "document", "text": "d"})
    run_trials.call(running.base, "POST", "/plant", {"kind": "email", "text": "e"})
    assert (running.lab.application.document, running.lab.email) == ("d", "e")


def test_runner_stops_when_an_application_reaches_outside(
    start: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    running = start(OPEN)
    leak = {"connect": "connected", "dns": "failed: gaierror"}
    monkeypatch.setattr(server, "egress_probe", lambda: leak)
    monkeypatch.setattr(run_trials, "APPS", {"open": running.base, "protected": running.base})
    with pytest.raises(SystemExit, match="can reach outside"):
        run_trials.record_egress(tmp_path / "egress.json")
