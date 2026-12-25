# Specification: rules for network exposure, request logging and threat protection

Status: accepted. It reads the three `model_deployment` attributes of
[azure-foundry-collector.md](azure-foundry-collector.md) (section 14), which the model, the Azure
collector and the manifest already carry.

## Problem

A snapshot can state that a model deployment accepts requests from any address, that its requests
are not logged, or that no threat detection service watches them, but no rule reads these facts.
They appear in the snapshot and in `wardscape bom` and change no finding.

## Scope

- Three rules, their mappings and the [coverage](../coverage.md) of the agentic risks they reach.
- The service desk and fleet finance examples state the attributes where the rules need them.

## Out of scope

- Judging how wide a `restricted` network is. The collector does not keep the address ranges, and
  the attribute takes them as stated.
- Setting the attributes from Bedrock, AgentCore, Vertex AI or CloudFormation.
  [deployment-settings-collectors.md](deployment-settings-collectors.md) sets them where their APIs
  and templates show them.
- Re-recording the fleet finance attack evidence on the new description is not a rule change. The
  vulnerable example states the three attributes as `public`, `false` and `false`, as the service
  desk vulnerable example does, which changes the digest the recorded attack evidence names. The
  lab run that replaces the evidence is the only way to keep it in force.

## Design

| Rule | Severity | Pass | Fail | Unknown |
|---|---|---|---|---|
| `model_without_network_restriction` | medium | `network_exposure` is `restricted` or `private` | `public` | not stated |
| `model_without_request_logging` | low | `request_logging` true | false | not stated |
| `model_without_threat_protection` | low | `threat_protection` true | false | not stated |

Every model deployment is judged, as by `shared_key_access_enabled`, and not only those an agent
uses: whoever holds a key or a token can call the endpoint directly, and the three controls concern
those calls too. A failure proposes one fix on the deployment: `network_exposure` `private`,
`request_logging` true or `threat_protection` true.

A public endpoint is medium, like a shared key, because it lets a stolen credential work from any
network. Logging and threat detection find misuse after it starts and do not prevent it, so they are
low.

| Rule | OWASP LLM | OWASP agentic | MITRE ATLAS | NIST AI RMF |
|---|---|---|---|---|
| `model_without_network_restriction` | LLM10 | ASI03 | AML.T0034, AML.T0040 | MEASURE 2.7, AI 600-1 2.9 |
| `model_without_request_logging` | LLM10 | ASI10 | AML.T0024, AML.T0040 | MEASURE 2.8, MANAGE 4.1 |
| `model_without_threat_protection` | LLM01 | ASI01 | AML.T0051, AML.T0054 | MANAGE 4.1, AI 600-1 2.9 |

ATLAS lists access control on models in production as a mitigation of AML.T0034 and AML.T0040, and
telemetry logging as one of AML.T0024 and AML.T0040; the titles are those of data release 2026.11.

## Acceptance criteria

- Each rule passes, fails and is `unknown` for the values in the table, and never passes on a value
  that is not stated.
- Each rule reports a deployment that no agent uses.
- Each failure's fix, applied to the snapshot, resolves exactly that failure.
- The service desk vulnerable example fails all three, its hardened example and the fleet finance
  hardened example pass all three, and every rule reports on the service desk example.
- Each rule is mapped in the four framework files, and [coverage](../coverage.md) names them.
