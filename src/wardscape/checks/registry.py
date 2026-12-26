"""Load rules and run them against a graph."""

from collections.abc import Sequence
from importlib.resources import files
from typing import Any

import yaml

from wardscape.checks.agent_bypasses_user_permissions import check as user_permissions
from wardscape.checks.agent_without_audit_logging import check as audit_logging
from wardscape.checks.base import Evaluate, Rule, RuleMetadata
from wardscape.checks.delegation_without_caller_identity import check as delegation
from wardscape.checks.identity_shared_between_agents import check as shared_identity
from wardscape.checks.identity_with_excess_access import check as excess_access
from wardscape.checks.irreversible_tool_without_approval import check as irreversible_tool
from wardscape.checks.mcp_server_not_pinned import check as pinned_server
from wardscape.checks.memory_poisoned_by_untrusted_input import check as memory_poisoning
from wardscape.checks.memory_without_tenant_isolation import check as memory_tenants
from wardscape.checks.model_without_network_restriction import check as network_restriction
from wardscape.checks.model_without_prompt_attack_filter import check as attack_filter
from wardscape.checks.model_without_request_logging import check as request_logging
from wardscape.checks.model_without_threat_protection import check as threat_protection
from wardscape.checks.retrieval_without_tenant_isolation import check as tenant_isolation
from wardscape.checks.shared_key_access_enabled import check as key_access
from wardscape.checks.tool_without_caller_authentication import check as caller_authentication
from wardscape.checks.unconfined_code_execution import check as code_execution
from wardscape.checks.untrusted_content_not_separated import check as content_separation
from wardscape.checks.untrusted_input_to_business_write import check as untrusted_write
from wardscape.checks.untrusted_input_to_external_channel import check as external_channel
from wardscape.graph.builder import SecurityGraph
from wardscape.model.finding import Finding, Status

# Registration is explicit so that a missing or misnamed rule fails at import time.
_EVALUATORS: dict[str, Evaluate] = {
    "agent_bypasses_user_permissions": user_permissions.evaluate,
    "agent_without_audit_logging": audit_logging.evaluate,
    "identity_shared_between_agents": shared_identity.evaluate,
    "identity_with_excess_access": excess_access.evaluate,
    "irreversible_tool_without_approval": irreversible_tool.evaluate,
    "delegation_without_caller_identity": delegation.evaluate,
    "mcp_server_not_pinned": pinned_server.evaluate,
    "memory_poisoned_by_untrusted_input": memory_poisoning.evaluate,
    "memory_without_tenant_isolation": memory_tenants.evaluate,
    "model_without_network_restriction": network_restriction.evaluate,
    "model_without_prompt_attack_filter": attack_filter.evaluate,
    "model_without_request_logging": request_logging.evaluate,
    "model_without_threat_protection": threat_protection.evaluate,
    "retrieval_without_tenant_isolation": tenant_isolation.evaluate,
    "shared_key_access_enabled": key_access.evaluate,
    "tool_without_caller_authentication": caller_authentication.evaluate,
    "unconfined_code_execution": code_execution.evaluate,
    "untrusted_content_not_separated": content_separation.evaluate,
    "untrusted_input_to_business_write": untrusted_write.evaluate,
    "untrusted_input_to_external_channel": external_channel.evaluate,
}
_FRAMEWORKS = (
    "owasp_llm.yaml",
    "owasp_agentic.yaml",
    "mitre_atlas.yaml",
    "nist_ai_rmf.yaml",
)


def load_rules() -> tuple[Rule, ...]:
    references: dict[str, list[str]] = {rule_id: [] for rule_id in _EVALUATORS}
    for filename in _FRAMEWORKS:
        framework = _read_yaml("compliance", filename)
        for control in framework["controls"]:
            for rule_id in control["rules"]:
                references[rule_id].append(
                    f"{framework['name']} {control['id']}: {control['title']}"
                )

    rules: list[Rule] = []
    for rule_id, evaluate in _EVALUATORS.items():
        metadata = RuleMetadata.model_validate(_read_yaml("checks", rule_id, "metadata.yaml"))
        if metadata.id != rule_id:
            raise ValueError(f"metadata id {metadata.id} does not match rule {rule_id}")
        rules.append(Rule(metadata, evaluate, tuple(references[rule_id])))
    return tuple(rules)


def run_rules(graph: SecurityGraph, rules: Sequence[Rule]) -> tuple[Finding, ...]:
    findings = [
        Finding(
            rule_id=rule.metadata.id,
            title=rule.metadata.title,
            severity=rule.metadata.severity,
            remediation=rule.metadata.remediation,
            references=rule.references,
            status=outcome.status,
            resource_id=outcome.resource_id,
            message=outcome.message,
            path=outcome.path,
            fixes=outcome.fixes if outcome.status is Status.FAIL else (),
            rule_source=rule.source,
        )
        for rule in rules
        for outcome in rule.evaluate(graph)
    ]
    return tuple(
        sorted(findings, key=lambda item: (-item.severity.rank, item.rule_id, item.fingerprint))
    )


def _read_yaml(*parts: str) -> dict[str, Any]:
    return yaml.safe_load(files("wardscape").joinpath(*parts).read_text(encoding="utf-8"))
