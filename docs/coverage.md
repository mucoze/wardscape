# Coverage of the OWASP Top 10 for Agentic Applications

For each risk in the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/), this
page lists the rules that reach it, or a written reason that posture cannot see it. It is where
the exit check of [phase 2](roadmap.md#2-agents-everywhere) starts: every risk needs a rule or a
reason.

The mapping is in [`owasp_agentic.yaml`](../src/wardscape/compliance/owasp_agentic.yaml) and is a
judgment, not a certification. A rule that reaches a risk lowers its likelihood or impact. It does
not remove the risk. The same rules are also mapped to
[MITRE ATLAS](../src/wardscape/compliance/mitre_atlas.yaml) and the
[NIST AI RMF](../src/wardscape/compliance/nist_ai_rmf.yaml); a test keeps the three files in line
with the registered rules.

| Risk | Rules that reach it | Reason where none does |
|---|---|---|
| ASI01 Agent Goal Hijack | `model_without_prompt_attack_filter`, `untrusted_content_not_separated`, `untrusted_input_to_business_write`, `untrusted_input_to_external_channel` | |
| ASI02 Tool Misuse and Exploitation | `irreversible_tool_without_approval`, `untrusted_input_to_business_write`, `agent_without_audit_logging`, `tool_without_caller_authentication` | |
| ASI03 Identity and Privilege Abuse | `agent_bypasses_user_permissions`, `identity_shared_between_agents`, `identity_with_excess_access`, `shared_key_access_enabled`, `tool_without_caller_authentication` | |
| ASI04 Agentic Supply Chain Vulnerabilities | `untrusted_input_to_business_write`, `untrusted_input_to_external_channel` | Covers only the poisoned tool: both rules treat a tool that another party controls, such as a remote MCP server or a community plugin, as an untrusted source. Pinning, signing and the origin of models and prompts are not in the snapshot; phase 2 adds MCP servers and an AI bill of materials. |
| ASI05 Unexpected Code Execution (RCE) | `unconfined_code_execution` | |
| ASI06 Memory & Context Poisoning | `untrusted_content_not_separated` | Covers retrieval sources only. Agent memory is not modeled until phase 2. |
| ASI07 Insecure Inter-Agent Communication | | The snapshot has no links between agents, so authentication, integrity and replay protection of their messages cannot be read. Phase 2 models delegation. |
| ASI08 Cascading Failures | | A cascade depends on how agents depend on each other and on runtime limits such as retries and budgets. Neither is in the snapshot, and posture settings alone do not show it. |
| ASI09 Human-Agent Trust Exploitation | | It concerns how a person comes to trust an agent's output, which a configuration cannot show. `irreversible_tool_without_approval` requires an approval step but does not judge whether the approver is misled. |
| ASI10 Rogue Agents | `agent_without_audit_logging` | Only the ability to notice and trace one is covered. Detecting drift or a changed agent needs runtime data that wardscape does not read. |
