import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from wardscape.collectors.base import CollectionError
from wardscape.collectors.fixture import FixtureCollector
from wardscape.model.snapshot import Snapshot

SCHEMA = Path(__file__).parents[2] / "schemas" / "snapshot.schema.json"


def test_published_schema_is_current() -> None:
    assert json.loads(SCHEMA.read_text()) == Snapshot.model_json_schema()


def test_rejects_duplicate_node(vulnerable: dict[str, Any]) -> None:
    vulnerable["nodes"].append(vulnerable["nodes"][0])
    with pytest.raises(ValidationError, match="duplicate node id"):
        Snapshot.model_validate(vulnerable)


def test_rejects_duplicate_edge(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"].append(vulnerable["edges"][0])
    with pytest.raises(ValidationError, match="duplicate edge"):
        Snapshot.model_validate(vulnerable)


def test_rejects_dangling_edge(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"][0]["target"] = "agent/missing"
    with pytest.raises(ValidationError, match="unknown node agent/missing"):
        Snapshot.model_validate(vulnerable)


def test_rejects_edge_between_wrong_kinds(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"][0]["target"] = "model/chat"
    with pytest.raises(ValidationError, match="cannot connect"):
        Snapshot.model_validate(vulnerable)


def test_rejects_access_on_other_edges(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"][0]["access"] = "read"
    with pytest.raises(ValidationError, match="only valid for has_role_on"):
        Snapshot.model_validate(vulnerable)


def test_rejects_approval_on_other_edges(vulnerable: dict[str, Any]) -> None:
    vulnerable["edges"][0]["approval"] = "human"
    with pytest.raises(ValidationError, match="only valid for can_invoke and delegates_to"):
        Snapshot.model_validate(vulnerable)


def test_rejects_approval_on_the_tool(vulnerable: dict[str, Any]) -> None:
    tool = next(item for item in vulnerable["nodes"] if item["id"] == "tool/update-credit-terms")
    tool["human_approval"] = True
    with pytest.raises(ValidationError, match="human_approval"):
        Snapshot.model_validate(vulnerable)


@pytest.mark.parametrize(
    ("attributes", "reason"),
    [
        ({"file_access": "full"}, "need effect code_execution"),
        ({"network_access": "open"}, "need effect code_execution"),
        ({"effect": "code_execution", "file_access": "anywhere"}, "file_access"),
        ({"effect": "code_execution", "network_access": "anywhere"}, "network_access"),
    ],
)
def test_rejects_an_invalid_boundary(
    vulnerable: dict[str, Any], attributes: dict[str, str], reason: str
) -> None:
    tool = next(item for item in vulnerable["nodes"] if item["id"] == "tool/update-credit-terms")
    tool.update(attributes)
    with pytest.raises(ValidationError, match=reason):
        Snapshot.model_validate(vulnerable)


def test_rejects_unknown_schema_version(vulnerable: dict[str, Any]) -> None:
    vulnerable["schema_version"] = "9.0"
    with pytest.raises(ValidationError):
        Snapshot.model_validate(vulnerable)


def test_load_error_does_not_echo_values(tmp_path: Path, vulnerable: dict[str, Any]) -> None:
    vulnerable["nodes"][0]["api_key"] = "do-not-print"
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(vulnerable))
    with pytest.raises(CollectionError) as error:
        FixtureCollector(path).collect()
    assert "api_key" in str(error.value)
    assert "do-not-print" not in str(error.value)
