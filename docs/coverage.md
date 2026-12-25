# Coverage of the OWASP Top 10 for Agentic Applications

For each risk in the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/), this
page lists the rules that reach it, or a written reason that posture cannot see it. It is the
exit check of [phase 2](roadmap.md#2-agents-everywhere): every risk needs a rule or a reason, and
each of the ten has one.

The mapping is in [`owasp_agentic.yaml`](../src/wardscape/compliance/owasp_agentic.yaml) and is a
judgment, not a certification. A rule that reaches a risk lowers its likelihood or impact. It does
not remove the risk. The same rules are also mapped to
[MITRE ATLAS](../src/wardscape/compliance/mitre_atlas.yaml) and the
[NIST AI RMF](../src/wardscape/compliance/nist_ai_rmf.yaml); a test keeps the three files in line
with the registered rules.

| Risk | Rules that reach it | Reason where none does |
|---|---|---|
| ASI01 Agent Goal Hijack | `memory_poisoned_by_untrusted_input`, `model_without_prompt_attack_filter`, `model_without_threat_protection`, `untrusted_content_not_separated`, `untrusted_input_to_business_write`, `untrusted_input_to_external_channel` | |
| ASI02 Tool Misuse and Exploitation | `irreversible_tool_without_approval`, `untrusted_input_to_business_write`, `agent_without_audit_logging`, `tool_without_caller_authentication` | |
| ASI03 Identity and Privilege Abuse | `agent_bypasses_user_permissions`, `delegation_without_caller_identity`, `identity_shared_between_agents`, `identity_with_excess_access`, `model_without_network_restriction`, `shared_key_access_enabled`, `tool_without_caller_authentication` | |
| ASI04 Agentic Supply Chain Vulnerabilities | `mcp_server_not_pinned`, `untrusted_input_to_business_write`, `untrusted_input_to_external_channel` | Covers MCP servers and the poisoned tool: an outside server must be pinned, and both path rules treat a tool that another party controls as an untrusted source. Signing, and the origin of models, prompts and plugins that are not MCP servers, are not in the snapshot. |
| ASI05 Unexpected Code Execution (RCE) | `unconfined_code_execution` | |
| ASI06 Memory & Context Poisoning | `memory_poisoned_by_untrusted_input`, `memory_without_tenant_isolation`, `untrusted_content_not_separated` | Covers the configuration of agent memory and retrieval sources: separation of untrusted content and tenant isolation. The entries of memory are never read, so poisoning that already happened is not found. |
| ASI07 Insecure Inter-Agent Communication | `delegation_without_caller_identity` | Covers who a delegated agent acts for and whether a person approves the handover, and the path rules follow delegations. Authentication, integrity and replay protection of the messages between agents are not in the snapshot. |
| ASI08 Cascading Failures | | A cascade depends on how agents depend on each other and on runtime limits such as retries and budgets. Neither is in the snapshot, and posture settings alone do not show it. |
| ASI09 Human-Agent Trust Exploitation | | It concerns how a person comes to trust an agent's output, which a configuration cannot show. `irreversible_tool_without_approval` requires an approval step but does not judge whether the approver is misled. |
| ASI10 Rogue Agents | `agent_without_audit_logging`, `model_without_request_logging` | Only the ability to notice and trace one is covered. Detecting drift or a changed agent needs runtime data that wardscape does not read. |
