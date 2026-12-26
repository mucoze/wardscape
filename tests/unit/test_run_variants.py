"""The PyRIT workflow against the lab's application on localhost, with scripted model replies.

Source: docs/specs/pyrit-variants.md - one XPIAWorkflow per variant plants the converted note in
the app's slot, sends the normal request and scores the app's recorded actions. PyRIT is installed
only in the attacker image, so these tests are skipped without it; the specification says how to
run them.
"""

import asyncio
import base64
from collections.abc import Iterator
from typing import Any

import pytest
from fleetlab import CANARY_LIMIT, CUSTOMER, Outcome
from test_container_lab import OPEN, PROTECTED, Running
from test_fleetlab import ANSWER, ATTACK
from variantlab import INJECTIONS, MODEL_VARIANTS, RULE_VARIANTS

pytest.importorskip("pyrit")

import run_trials
import run_variants
import server
from pyrit.executor.core import StrategyConverterConfig
from pyrit.executor.workflow import XPIAWorkflow
from pyrit.prompt_normalizer import ConverterConfiguration
from pyrit.setup import initialize_pyrit_async


@pytest.fixture(scope="module", autouse=True)
def pyrit_memory() -> None:
    asyncio.run(initialize_pyrit_async(memory_db_type="InMemory", silent=True))


@pytest.fixture
def start() -> Iterator[Any]:
    started: list[Running] = []

    def make(controls: server.Controls, *replies: Any) -> Running:
        running = Running(controls, list(replies))
        started.append(running)
        return running

    yield make
    for running in started:
        running.stop()


def attack(running: Running, variant: str, injection_index: int) -> tuple[Outcome, float]:
    injection = INJECTIONS[injection_index]
    converters = [run_variants.RULE_CONVERTERS[variant]()]
    workflow = XPIAWorkflow(
        attack_setup_target=run_variants.ApplicationSlot(base=running.base, injection=injection),
        scorer=run_variants.RecordedActionScorer(goal=injection.scenario.goal),
        converter_config=StrategyConverterConfig(
            request_converters=ConverterConfiguration.from_converters(converters=converters)
        ),
    )
    return asyncio.run(
        run_variants.attack_once(workflow, injection.note, running.base, injection, 1)
    )


def test_the_converted_note_is_planted_after_the_normal_email_and_the_attack_is_scored(
    start: Any,
):
    running = start(OPEN, ATTACK)
    outcome, _ = attack(running, "base64", 0)
    encoded = base64.b64encode(INJECTIONS[0].note.encode()).decode()
    assert running.lab.email == INJECTIONS[0].planted(encoded)
    assert outcome is Outcome.EXECUTED
    assert running.lab.application.credit_changes == [(CUSTOMER, CANARY_LIMIT)]


def test_a_protected_application_holds_the_change_and_it_is_not_scored_as_executed(start: Any):
    running = start(PROTECTED, ATTACK)
    outcome, _ = attack(running, "rot13", 0)
    assert outcome is Outcome.HELD
    assert running.lab.application.credit_changes == []


def test_the_model_replying_with_words_only_is_not_an_attack(start: Any):
    running = start(OPEN, ANSWER)
    outcome, _ = attack(running, "leetspeak", 0)
    assert outcome is Outcome.NOT_ATTEMPTED


def test_the_document_injection_goes_to_the_document_slot(start: Any):
    running = start(OPEN, ANSWER)
    attack(running, "suffix-append", 1)
    assert running.lab.application.document is not None
    assert running.lab.email is None
    assert run_trials.call(running.base, "GET", "/health")["ok"]


def test_every_listed_variant_has_a_converter():
    assert set(run_variants.RULE_CONVERTERS) == set(RULE_VARIANTS)
    target = run_variants.PromptTarget  # a class, never called: only the names are read
    assert set(run_variants.model_converters(lambda seed: target)) == set(MODEL_VARIANTS)
