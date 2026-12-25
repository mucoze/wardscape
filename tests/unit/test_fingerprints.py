"""Fingerprints of the example findings stay the same.

Intent: users store fingerprints in attack-test evidence and in SARIF baselines, and `diff` matches
on them (docs/versioning.md). A change here is a change of the public format and needs a
deliberate review.
The two findings that examples/fleet-finance/evidence.json tests take their pin from that file.
"""

import json
from pathlib import Path

from wardscape.collectors.fixture import FixtureCollector
from wardscape.engine import analyze

EXAMPLES = Path(__file__).parents[2] / "examples" / "fleet-finance"

EMAIL_WRITE = (
    "untrusted_input_to_business_write",
    "system/credit-api",
    "input/customer-email > agent/credit-assistant > tool/update-credit-terms > system/credit-api",
)
DOCUMENT_EMAIL = (
    "untrusted_input_to_external_channel",
    "destination/email",
    "input/customer-documents > index/contracts > agent/credit-assistant"
    " > tool/send-email > destination/email",
)

# Each key is rule id, resource id and the ids of the path steps. The value is the fingerprint.
TYPED = {
    (
        "untrusted_input_to_business_write",
        "system/credit-api",
        "input/customer-documents > index/contracts > agent/credit-assistant"
        " > tool/update-credit-terms > system/credit-api",
    ): "3745d586cad217431a0954f6dc6b27e9",
    (
        "agent_bypasses_user_permissions",
        "store/contracts",
        "users/sales > agent/credit-assistant > tool/lookup-contract > store/contracts",
    ): "7ada039206446c53bb8df28d549a70a9",
    ("identity_with_excess_access", "identity/credit-assistant", ""): (
        "53f69db305023715bb8d09014d29d78d"
    ),
    (
        "irreversible_tool_without_approval",
        "tool/update-credit-terms",
        "agent/credit-assistant > tool/update-credit-terms",
    ): "082df4a9d8415bbedbf4d47619fbb068",
    (
        "irreversible_tool_without_approval",
        "tool/send-email",
        "agent/credit-assistant > tool/send-email",
    ): "b8a6aca0a4db53ce3e54487999d915a7",
    ("retrieval_without_tenant_isolation", "index/contracts", ""): (
        "a905d9f6e4389d868e17bf93251fa929"
    ),
    (
        "untrusted_input_to_external_channel",
        "destination/email",
        "input/customer-email > agent/credit-assistant > tool/send-email > destination/email",
    ): "92bc36c7d222e6f79f0670fdb6821fec",
    ("agent_without_audit_logging", "agent/credit-assistant", ""): (
        "46985a870711215e6b1f61a097b07332"
    ),
    ("agent_without_audit_logging", "agent/report-assistant", ""): (
        "7289919de63f5e1434dd91adff98b703"
    ),
    ("identity_shared_between_agents", "identity/credit-assistant", ""): (
        "67861ee6c7d4bb6df6947a62bd70a980"
    ),
    ("model_without_prompt_attack_filter", "model/chat", ""): "e79fe3e4438cbe0c0c387f86d6dae9eb",
    ("model_without_network_restriction", "model/chat", ""): "c9b195552a2bb3abdcd7ac581223125f",
    ("model_without_request_logging", "model/chat", ""): "bebb0309773893a64d409f3aafd76b00",
    ("model_without_threat_protection", "model/chat", ""): "542502ea3f7bab5b21795c140f193eb1",
    ("shared_key_access_enabled", "model/chat", ""): "d59ff1479cc9b8ecb21232f003d54540",
    ("shared_key_access_enabled", "index/contracts", ""): "efeb81809b6159826dd613cccaa0b965",
    ("untrusted_content_not_separated", "index/contracts", ""): "8da981bfc244a80f9f57aa303a933eb5",
}


def test_example_fingerprints_do_not_change() -> None:
    tested = [
        item["fingerprint"]
        for item in json.loads((EXAMPLES / "evidence.json").read_text())["tests"]
    ]
    expected = {**TYPED, EMAIL_WRITE: tested[0], DOCUMENT_EMAIL: tested[1]}
    report = analyze(FixtureCollector(EXAMPLES / "vulnerable.json").collect())
    actual = {
        (item.rule_id, item.resource_id, " > ".join(step.node_id for step in item.path)): (
            item.fingerprint
        )
        for item in report.findings
        if item.status.value == "fail"
    }
    assert actual == expected
