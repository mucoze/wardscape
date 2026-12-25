# Coverage of the OWASP Top 10 for Agentic Applications

For each risk in the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/), this

The mapping is in [`owasp_agentic.yaml`](../src/wardscape/compliance/owasp_agentic.yaml) and is a
judgment, not a certification. A rule that reaches a risk lowers its likelihood or impact. It does
not remove the risk. The same rules are also mapped to
[MITRE ATLAS](../src/wardscape/compliance/mitre_atlas.yaml) and the
[NIST AI RMF](../src/wardscape/compliance/nist_ai_rmf.yaml); a test keeps the three files in line
with the registered rules.

| Risk | Rules that reach it | Reason where none does |
|---|---|---|
| ASI02 Tool Misuse and Exploitation | `irreversible_tool_without_approval`, `untrusted_input_to_business_write`, `agent_without_audit_logging`, `tool_without_caller_authentication` | |
| ASI05 Unexpected Code Execution (RCE) | `unconfined_code_execution` | |
| ASI08 Cascading Failures | | A cascade depends on how agents depend on each other and on runtime limits such as retries and budgets. Neither is in the snapshot, and posture settings alone do not show it. |
| ASI09 Human-Agent Trust Exploitation | | It concerns how a person comes to trust an agent's output, which a configuration cannot show. `irreversible_tool_without_approval` requires an approval step but does not judge whether the approver is misled. |
