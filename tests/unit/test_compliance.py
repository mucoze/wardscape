"""Framework files name only registered rules and well-formed control identifiers.

Intent: the mappings task (identifiers and titles only, ADR 0004).
"""

import re
from importlib.resources import files
from typing import Any

import pytest
import yaml

from wardscape.checks.registry import load_rules

ID_PATTERNS = {
    "owasp_llm.yaml": r"LLM(0[1-9]|10):2025",
    "owasp_agentic.yaml": r"ASI(0[1-9]|10)",
    "mitre_atlas.yaml": r"AML\.T\d{4}(\.\d{3})?",
    "nist_ai_rmf.yaml": (
        r"((GOVERN [1-6]|MAP [1-5]|MEASURE [1-4]|MANAGE [1-4])\.\d{1,2}"
        r"|AI 600-1 2\.(\d|1[0-2]))"
    ),
}


def read(filename: str) -> dict[str, Any]:
    text = files("wardscape").joinpath("compliance", filename).read_text(encoding="utf-8")
    return yaml.safe_load(text)


def test_every_framework_file_is_registered() -> None:
    present = {item.name for item in files("wardscape").joinpath("compliance").iterdir()} - {
        "__init__.py",
        "__pycache__",
    }
    assert present == set(ID_PATTERNS)
    references = [reference for rule in load_rules() for reference in rule.references]
    for filename in ID_PATTERNS:
        assert any(reference.startswith(read(filename)["name"]) for reference in references)


@pytest.mark.parametrize("filename", sorted(ID_PATTERNS))
def test_framework_names_only_registered_rules_and_well_formed_ids(filename: str) -> None:
    framework = read(filename)
    registered = {rule.metadata.id for rule in load_rules()}
    ids = [control["id"] for control in framework["controls"]]

    assert len(ids) == len(set(ids))
    for control in framework["controls"]:
        assert re.fullmatch(ID_PATTERNS[filename], control["id"]), control["id"]
        assert control["title"].strip()
        assert len(control["rules"]) == len(set(control["rules"]))
        assert set(control["rules"]) <= registered, control["id"]


def test_agentic_file_lists_all_ten_risks() -> None:
    ids = [control["id"] for control in read("owasp_agentic.yaml")["controls"]]
    assert ids == [f"ASI{number:02d}" for number in range(1, 11)]


def test_findings_name_agentic_atlas_and_nist_controls() -> None:
    rule = next(item for item in load_rules() if item.metadata.id == "unconfined_code_execution")
    assert rule.references == (
        "OWASP Top 10 for LLM Applications LLM06:2025: Excessive Agency",
        "OWASP Top 10 for Agentic Applications ASI05: Unexpected Code Execution (RCE)",
        "MITRE ATLAS AML.T0050: Command and Scripting Interpreter",
        "MITRE ATLAS AML.T0053: AI Agent Tool Invocation",
        "NIST AI RMF MAP 3.5: Human oversight processes",
        "NIST AI RMF MEASURE 2.7: Security and resilience evaluated",
        "NIST AI RMF AI 600-1 2.9: Information Security",
    )
