from pathlib import Path
from typing import Any

import pytest
import yaml

from wardscape.collectors.base import CollectionError
from wardscape.collectors.fixture import FixtureCollector
from wardscape.collectors.manifest import ManifestCollector
from wardscape.engine import analyze
from wardscape.model.edges import Edge, EdgeKind
from wardscape.model.nodes import (
    AccessLevel,
    Approval,
    FileAccess,
    ModelDeployment,
    NetworkAccess,
    NetworkExposure,
    Tool,
    ToolOrigin,
)
from wardscape.model.snapshot import CollectionGap, Snapshot

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"
HEADER = "version: 1\nlast_reviewed: 2026-01-01\n"


def collect_error(tmp_path: Path, content: str) -> str:
    path = tmp_path / "wardscape.yaml"
    path.write_text(content)
    with pytest.raises(CollectionError) as error:
        ManifestCollector(path).collect()
    return str(error.value)


def relationship(snapshot: Snapshot, source: str, target: str) -> Edge:
    return next(
        edge
        for edge in snapshot.edges
        if (edge.source, edge.target, edge.kind) == (source, target, EdgeKind.CAN_INVOKE)
    )


def without(section: str, name: str, field: str) -> dict[str, Any]:
    """The example manifest with one relationship removed."""
    document = yaml.safe_load((EXAMPLES / "wardscape.yaml").read_text(encoding="utf-8"))
    del document[section][name][field]
    return document


def collect(tmp_path: Path, document: dict[str, Any]) -> Snapshot:
    path = tmp_path / "wardscape.yaml"
    path.write_text(yaml.safe_dump(document))
    return ManifestCollector(path).collect()


def test_example_is_equivalent_to_the_json_snapshot() -> None:
    manifest = ManifestCollector(EXAMPLES / "wardscape.yaml").collect()
    snapshot = FixtureCollector(EXAMPLES / "vulnerable.json").collect()
    assert set(manifest.nodes) == set(snapshot.nodes)
    assert set(manifest.edges) == set(snapshot.edges)
    assert analyze(manifest) == analyze(snapshot)


def test_example_states_every_relationship() -> None:
    # No tool states an identity: a tool without one runs as the identity of its agent.
    assert ManifestCollector(EXAMPLES / "wardscape.yaml").collect().gaps == ()


@pytest.mark.parametrize(
    ("section", "name", "field", "scope"),
    [
        ("agents", "credit-assistant", "identity", "agent/credit-assistant.identity"),
        ("agents", "credit-assistant", "inputs", "agent/credit-assistant.inputs"),
        ("agents", "credit-assistant", "knowledge", "agent/credit-assistant.knowledge"),
        ("agents", "credit-assistant", "models", "agent/credit-assistant.models"),
        ("agents", "credit-assistant", "tools", "agent/credit-assistant.tools"),
        ("agents", "credit-assistant", "users", "agent/credit-assistant.users"),
        ("tools", "lookup-contract", "reads", "tool/lookup-contract.reads"),
        ("tools", "lookup-contract", "writes", "tool/lookup-contract.writes"),
        ("tools", "lookup-contract", "sends_to", "tool/lookup-contract.sends_to"),
        ("knowledge_sources", "contracts", "content", "index/contracts.content"),
        ("user_groups", "sales", "roles", "users/sales.roles"),
        ("identities", "credit-assistant", "roles", "identity/credit-assistant.roles"),
    ],
)
def test_a_relationship_left_out_is_a_gap(
    tmp_path: Path, section: str, name: str, field: str, scope: str
) -> None:
    snapshot = collect(tmp_path, without(section, name, field))
    assert snapshot.gaps == (CollectionGap(scope=scope, reason="not described in the manifest"),)


def test_none_is_not_a_gap(tmp_path: Path) -> None:
    # The example already states empty lists and `roles: {}`.
    document = without("agents", "report-assistant", "identity")
    document["agents"]["report-assistant"]["identity"] = None
    assert collect(tmp_path, document).gaps == ()


def test_a_pair_states_who_approves_the_calls(tmp_path: Path) -> None:
    document = yaml.safe_load((EXAMPLES / "wardscape.yaml").read_text(encoding="utf-8"))
    document["agents"]["credit-assistant"]["tools"] = [
        {"update-credit-terms": "model"},
        "send-email",
    ]
    snapshot = collect(tmp_path, document)
    agent = "agent/credit-assistant"
    assert relationship(snapshot, agent, "tool/update-credit-terms").approval is Approval.MODEL
    # A name on its own leaves the approval unknown.
    assert relationship(snapshot, agent, "tool/send-email").approval is None


def test_a_manifest_states_the_boundary_of_code(tmp_path: Path) -> None:
    document = yaml.safe_load((EXAMPLES / "wardscape.yaml").read_text(encoding="utf-8"))
    document["tools"]["shell"] = {
        "effect": "code_execution",
        "reads": [],
        "writes": [],
        "sends_to": [],
        "file_access": "limited",
        "network_access": "blocked",
    }
    document["agents"]["credit-assistant"]["tools"].append({"shell": "human"})
    snapshot = collect(tmp_path, document)
    tool = next(
        node for node in snapshot.nodes if isinstance(node, Tool) and node.id == "tool/shell"
    )
    assert (tool.file_access, tool.network_access) == (FileAccess.LIMITED, NetworkAccess.BLOCKED)
    assert snapshot.gaps == ()


@pytest.mark.parametrize("origin", list(ToolOrigin))
def test_a_manifest_states_who_controls_a_tool(tmp_path: Path, origin: ToolOrigin) -> None:
    document = yaml.safe_load((EXAMPLES / "wardscape.yaml").read_text(encoding="utf-8"))
    document["tools"]["lookup-contract"]["origin"] = origin.value
    snapshot = collect(tmp_path, document)
    tool = next(node for node in snapshot.nodes if node.id == "tool/lookup-contract")
    assert isinstance(tool, Tool) and tool.origin is origin


def test_a_role_on_a_tool_is_access_to_the_code_that_runs_it(tmp_path: Path) -> None:
    """A role can name a tool, such as one whose Lambda function the identity may call."""
    document = yaml.safe_load((EXAMPLES / "wardscape.yaml").read_text(encoding="utf-8"))
    document["identities"]["credit-assistant"]["roles"]["lookup-contract"] = "read"
    snapshot = collect(tmp_path, document)
    roles = {
        (edge.source, edge.target): edge.access
        for edge in snapshot.edges
        if edge.kind is EdgeKind.HAS_ROLE_ON
    }
    assert roles[("identity/credit-assistant", "tool/lookup-contract")] is AccessLevel.READ


def test_gaps_are_sorted_by_scope(tmp_path: Path) -> None:
    # The knowledge source comes after the tool in the file and before it by scope.
    document = without("knowledge_sources", "contracts", "content")
    del document["tools"]["lookup-contract"]["writes"]
    assert [gap.scope for gap in collect(tmp_path, document).gaps] == [
        "index/contracts.content",
        "tool/lookup-contract.writes",
    ]


def test_omitted_values_stay_unknown(tmp_path: Path) -> None:
    path = tmp_path / "wardscape.yaml"
    path.write_text(HEADER + "agents:\n  helper:\n")
    (node,) = ManifestCollector(path).collect().nodes
    assert node.name == "helper"
    assert node.kind == "agent" and node.audit_logging is None


def test_a_manifest_states_the_network_logging_and_protection_of_a_model(tmp_path: Path) -> None:
    """Section 14 of docs/specs/azure-foundry-collector.md: a manifest can state all three."""
    path = tmp_path / "wardscape.yaml"
    path.write_text(
        HEADER + "models:\n  chat:\n    network_exposure: private\n"
        "    request_logging: true\n    threat_protection: false\n"
    )
    (node,) = ManifestCollector(path).collect().nodes
    assert isinstance(node, ModelDeployment)
    assert (node.network_exposure, node.request_logging, node.threat_protection) == (
        NetworkExposure.PRIVATE,
        True,
        False,
    )


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("agent: {}", "unknown section: agent"),
        ("tools: []", "tools: must be a mapping"),
        ("tools: {a: {efect: read}}", "tools.a.efect: Extra inputs are not permitted"),
        ("tools: {a: {effect: delete}}", "tools.a.effect"),
        ("tools: {a: {origin: vendor}}", "tools.a.origin"),
        ("tools: {a: {file_access: full}}", "tools.a: Value error, file_access"),
        ("tools: {a: {effect: code_execution, file_access: anywhere}}", "tools.a.file_access"),
        ("agents: {a: {file_access: full}}", "agents.a.file_access"),
        ("models: {a: {network_exposure: internet}}", "models.a.network_exposure"),
        ("tools: {a: {provenance: observed}}", "tools.a: provenance cannot be set"),
        ("tools: {1: {}}", "tools: keys must be text"),
        ("agents: {a: {tools: [b]}}", "agents.a.tools: 'b' is not defined in tools"),
        ("agents: {a: {tools: b}}", "agents.a.tools: must be a list"),
        ("agents: {a: {identity: [b]}}", "agents.a.identity: must be the name of one identity"),
        (
            "tools: {a: {reads: [x]}}\ndata_stores: {x: }\nbusiness_systems: {x: }",
            "'x' is ambiguous between business_systems, data_stores",
        ),
        (
            "identities: {a: {roles: {x: owner}}}\ndata_stores: {x: }",
            "identities.a.roles.access",
        ),
        (
            "identities: {a: {roles: {x: read}}}\nmodels: {x: }\ntools: {x: }",
            "'x' is ambiguous between models, tools",
        ),
        (
            "agents: {a: {inputs: [{b: untrusted}]}}\nexternal_inputs: {b: {}}",
            "entries must be text",
        ),
        ("agents: {a: {tools: [{b: maybe}]}}\ntools: {b: {}}", "agents.a.tools.approval"),
        ("agents: {a: {tools: [{b: human, c: none}]}}\ntools: {b: {}}", "a pair must hold"),
        ("tools:\n  a: {effect: read, effect: write}", "line 4: duplicate key"),
        ("tools: &x {}\nagents: *x", "line 4: aliases are not supported"),
        ("tools: [", "line"),
    ],
)
def test_rejects_invalid_manifest(tmp_path: Path, body: str, expected: str) -> None:
    assert expected in collect_error(tmp_path, HEADER + body)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("", "version: must be 1"),
        ("version: 2", "version: must be 1"),
        ("version: 1", "last_reviewed: must be a date"),
        ("- a", "manifest: must be a mapping"),
        ("[" * 5000, "not a valid YAML document"),
        ("a: !!python/object/apply:os.system [id]", "could not determine a constructor"),
    ],
)
def test_rejects_invalid_document(tmp_path: Path, content: str, expected: str) -> None:
    assert expected in collect_error(tmp_path, content)


def test_errors_do_not_echo_values(tmp_path: Path) -> None:
    message = collect_error(tmp_path, HEADER + "tools: {a: {api_key: do-not-print}}")
    assert "api_key" in message
    assert "do-not-print" not in message
