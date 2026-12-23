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
