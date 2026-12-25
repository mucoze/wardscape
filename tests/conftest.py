import json
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).parent.parent
EXAMPLES = ROOT / "examples" / "fleet-finance"


def load_example(name: str) -> dict[str, Any]:
    return json.loads((EXAMPLES / f"{name}.json").read_text())


@pytest.fixture
def vulnerable() -> dict[str, Any]:
    return load_example("vulnerable")


@pytest.fixture
def hardened() -> dict[str, Any]:
    return load_example("hardened")


@pytest.fixture
def reviewed_vulnerable_findings() -> list[dict[str, Any]]:
    """The findings of the vulnerable example as tests/golden/test_fleet_finance.py pins them."""
    return json.loads((ROOT / "tests" / "golden" / "vulnerable.json").read_text())["findings"]
