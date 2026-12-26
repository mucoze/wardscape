"""Custom rules (docs/specs/policy-and-custom-rules.md, ADR 0015): evaluation and file format."""

import json
from pathlib import Path

import pytest

from wardscape.collectors.base import CollectionError
from wardscape.collectors.custom_rules import load_custom_rules
from wardscape.collectors.fixture import FixtureCollector
from wardscape.engine import analyze
from wardscape.model.finding import Status

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
RULE = """\
version: 1
rules:
  - id: custom.writing_tool_without_call_log
    title: A tool that writes must log each call
    severity: medium
    description: Unlogged writes leave no trace.
    remediation: Log each call.
    applies_to: tool
    filter: {{ attribute: effect, in: [write, irreversible] }}
    fail_when: {fail_when}
    message: "'{{name}}' is not logged."
"""
UNLOGGED = "{ attribute: call_logging, is_not: true }"


def rule_file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(text)
    return path


def snapshot_with_call_logging(tmp_path: Path, value: bool | None) -> Path:
    document = json.loads((EXAMPLES / "vulnerable.json").read_text())
    for node in document["nodes"]:
        if node["kind"] == "tool":
            node["call_logging"] = value
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(document))
    return path


def statuses(tmp_path: Path, logging: bool | None) -> set[Status]:
    rules = load_custom_rules((rule_file(tmp_path, RULE.format(fail_when=UNLOGGED)),))
    snapshot = FixtureCollector(snapshot_with_call_logging(tmp_path, logging)).collect()
    report = analyze(snapshot, custom_rules=rules)
    return {item.status for item in report.findings if item.rule_source == "custom"}


@pytest.mark.parametrize(
    ("call_logging", "expected"),
    [(False, Status.FAIL), (True, Status.PASS), (None, Status.UNKNOWN)],
)
def test_a_missing_attribute_is_unknown_and_never_a_pass(
    tmp_path: Path, call_logging: bool | None, expected: Status
) -> None:
    assert statuses(tmp_path, call_logging) == {expected}


def test_only_nodes_matching_the_filter_are_judged(tmp_path: Path) -> None:
    rules = load_custom_rules((rule_file(tmp_path, RULE.format(fail_when=UNLOGGED)),))
    report = analyze(FixtureCollector(EXAMPLES / "vulnerable.json").collect(), custom_rules=rules)
    judged = {item.resource_id for item in report.findings if item.rule_source == "custom"}
    # The example has two writing tools and also read-only ones.
    assert len(judged) == 2


def test_a_failure_uses_the_message_and_the_rule_metadata(tmp_path: Path) -> None:
    rules = load_custom_rules((rule_file(tmp_path, RULE.format(fail_when=UNLOGGED)),))
    snapshot = FixtureCollector(snapshot_with_call_logging(tmp_path, False)).collect()
    (first, *_) = (
        item for item in analyze(snapshot, custom_rules=rules).findings if item.rule_source
    )
    assert first.rule_id == "custom.writing_tool_without_call_log"
    assert first.message.endswith("is not logged.")
    assert first.severity.value == "medium"
    assert first.remediation == "Log each call."


@pytest.mark.parametrize(
    ("fail_when", "expected"),
    [
        # Kleene AND of filter and failure: unknown unless the failure is false anyway.
        ("{ attribute: effect, in: [write, irreversible] }", {Status.UNKNOWN, Status.PASS}),
        (
            "{ all: [{ attribute: effect, is: read }, { attribute: effect, is: write }] }",
            {Status.PASS},
        ),
    ],
)
def test_an_undecidable_filter_leaves_the_node_unknown_unless_it_passes_anyway(
    tmp_path: Path, fail_when: str, expected: set[Status]
) -> None:
    text = RULE.format(fail_when=fail_when).replace(
        "{ attribute: effect, in: [write, irreversible] }",
        "{ attribute: call_logging, is: true }",
        1,
    )
    rules = load_custom_rules((rule_file(tmp_path, text),))
    snapshot = FixtureCollector(snapshot_with_call_logging(tmp_path, None)).collect()
    results = [i for i in analyze(snapshot, custom_rules=rules).findings if i.rule_source]
    assert {i.status for i in results} == expected
    assert all("call_logging" in i.message for i in results if i.status is Status.UNKNOWN)


@pytest.mark.parametrize(
    ("condition", "logging", "expected"),
    [
        # all: false wins over unknown; any: true wins over unknown (Kleene logic).
        (
            "{ all: [{ attribute: effect, is: read }, { attribute: call_logging, is: true }] }",
            None,
            Status.PASS,
        ),
        (
            "{ any: [{ attribute: effect, is_not: read }, { attribute: call_logging, is: true }] }",
            None,
            Status.FAIL,
        ),
        (
            "{ all: [{ attribute: effect, is_not: read }, { attribute: call_logging, is: true }] }",
            None,
            Status.UNKNOWN,
        ),
        ("{ not: { attribute: call_logging, is: true } }", None, Status.UNKNOWN),
        ("{ not: { attribute: call_logging, is: true } }", True, Status.PASS),
        ("{ attribute: effect, not_in: [read, code_execution] }", None, Status.FAIL),
    ],
)
def test_conditions_combine_as_three_valued_logic(
    tmp_path: Path, condition: str, logging: bool | None, expected: Status
) -> None:
    rules = load_custom_rules((rule_file(tmp_path, RULE.format(fail_when=condition)),))
    snapshot = FixtureCollector(snapshot_with_call_logging(tmp_path, logging)).collect()
    found = {i.status for i in analyze(snapshot, custom_rules=rules).findings if i.rule_source}
    assert found == {expected}


def test_a_custom_rule_leaves_every_other_finding_unchanged(tmp_path: Path) -> None:
    rules = load_custom_rules((rule_file(tmp_path, RULE.format(fail_when=UNLOGGED)),))
    snapshot = FixtureCollector(EXAMPLES / "vulnerable.json").collect()
    plain = analyze(snapshot)
    with_rules = analyze(snapshot, custom_rules=rules)
    kept = tuple(i for i in with_rules.findings if i.rule_source is None)
    assert kept == plain.findings


CANARY = "CANARY-7f3a"


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\nrules: []\n",
        RULE.format(fail_when="{ attribute: nonexistent, is: true }"),
        RULE.format(fail_when="{ attribute: call_logging, is: write }"),
        RULE.format(fail_when="{ attribute: effect, is: true }"),
        RULE.format(fail_when="{ attribute: effect, is: delete }"),
        RULE.format(fail_when="{ attribute: kind, is: tool }"),
        RULE.format(fail_when="{ attribute: effect, is: write, is_not: read }"),
        RULE.format(fail_when="{ all: [{ attribute: effect, is: write }], any: [] }"),
        RULE.format(fail_when="{ all: [] }"),
        RULE.format(fail_when="{ not: " * 5 + "{ attribute: effect, is: write }" + " }" * 5),
        RULE.format(
            fail_when="{ any: [" + ", ".join(["{ attribute: effect, is: write }"] * 21) + "] }"
        ),
        RULE.format(fail_when=UNLOGGED).replace("{name}", "{description}"),
        RULE.format(fail_when=UNLOGGED).replace("{name}", "{name!r}"),
        RULE.format(fail_when=UNLOGGED).replace("{name}", "{"),
        RULE.format(fail_when=UNLOGGED).replace("custom.", "other."),
        RULE.format(fail_when=UNLOGGED)
        .replace("custom.writing_tool_without_call_log", "custom.agent_without_audit_logging", 1)
        .replace("applies_to: tool", "applies_to: agent"),
        RULE.format(fail_when=UNLOGGED).replace("id: ", f"{CANARY}: x\n    id: "),
        RULE.format(fail_when=UNLOGGED) + "&a [1]\n",
        "{{{",
    ],
)
def test_a_bad_rule_file_exits_without_repeating_any_value(tmp_path: Path, text: str) -> None:
    with pytest.raises(CollectionError) as error:
        load_custom_rules((rule_file(tmp_path, text),))
    assert CANARY not in str(error.value)


def test_a_rule_may_not_reuse_a_built_in_id_or_an_id_of_another_file(tmp_path: Path) -> None:
    first = rule_file(tmp_path, RULE.format(fail_when=UNLOGGED))
    second = tmp_path / "second.yaml"
    second.write_text(first.read_text())
    with pytest.raises(CollectionError, match="already used"):
        load_custom_rules((first, second))


def test_a_file_over_one_megabyte_is_refused(tmp_path: Path) -> None:
    path = rule_file(tmp_path, "version: 1\nrules: []\n# " + "x" * 1_000_001)
    with pytest.raises(CollectionError, match="1 MB"):
        load_custom_rules((path,))


def test_a_missing_file_is_refused_with_its_path(tmp_path: Path) -> None:
    with pytest.raises(CollectionError, match="cannot read"):
        load_custom_rules((tmp_path / "absent.yaml",))
