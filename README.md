# wardscape

**How far can a prompt reach inside your systems?**

AI agents read content that outsiders control, such as emails, documents and web pages, and call
tools that change real systems. Each setting can look harmless alone while the combination gives
an attacker a route from a hidden instruction to a business transaction.

wardscape models agents, tools, knowledge sources and the systems behind them as a graph. It
then reports the routes that untrusted content can take, and what would break them.

![Animated diagram of one wardscape scan. A manifest, code and MCP files, and templates and clouds become one versioned JSON snapshot. Deterministic code builds a graph from it, runs the rules and writes a report of findings and ranked fixes. One route the rules found runs from Customer email (untrusted input) through Credit assistant (agent) and Update credit terms (tool, no approval) to Credit API (business system). It is marked CRITICAL: untrusted input reaches a business write.](docs/images/architecture.gif)

Collectors turn a manifest, agent code and MCP files, or templates and cloud accounts into one
versioned snapshot. Deterministic code builds the graph, runs the rules and reports each route,
such as the one from the example below: a customer email reaches the Credit API through a tool
that needs no approval.

## Try it

You need [uv](https://docs.astral.sh/uv/). It installs a suitable Python version if necessary.

```console
$ uv sync
$ uv run wardscape scan examples/fleet-finance/wardscape.yaml
CRITICAL Untrusted input must not drive writes to business systems
  'Customer email' can influence writes to 'Credit API' through 'Update credit terms', and nothing stops a call.
  Path:
    Customer email [external_input, declared]
    -> Credit assistant [agent, declared] (link: declared)
    -> Update credit terms [tool, declared] (link: declared)
    -> Credit API [business_system, declared] (link: declared)
```

The output above is shortened. The fictional assistant answers questions about fleet financing
contracts, changes credit terms and sends email. `hardened.json` describes the same application with
controls such as human approval, tenant isolation and separate identities. Its scan reports no
failures.

| Example | Shows |
|---|---|
| [`fleet-finance`](examples/fleet-finance/README.md) | A fictional fleet financing assistant, with a lab that attacks it |
| [`bedrock-assistant`](examples/bedrock-assistant/template.yaml) | Bedrock agents in a CloudFormation template, completed by a manifest |
| [`service-desk`](examples/service-desk/vulnerable.yaml) | A fictional IT service desk with a third-party tool, a code interpreter and a knowledge base shared by several customers. Every rule reports on it, and [`hardened.yaml`](examples/service-desk/hardened.yaml) has no failures |

## Point it at your application

| Your application is described by | Command | Guide |
|---|---|---|
| A manifest that you write | `wardscape scan wardscape.yaml` | [Describe your application](docs/guide/manifest.md) |
| Agent code and MCP files | `wardscape collect project DIR` | [Read files](docs/guide/project-files.md) |
| Saved MCP tool lists | `wardscape collect project DIR --mcp-tools DIR` | [Read files](docs/guide/project-files.md) |
| A CloudFormation or CDK template | `wardscape collect cloudformation TEMPLATE` | [CloudFormation](docs/guide/cloudformation.md) |
| An AWS account (Bedrock, AgentCore) | `wardscape collect bedrock --region REGION` | [AWS account](docs/guide/aws.md) |
| A Google Vertex AI project | `wardscape collect vertex --project ID --location LOCATION` | [Vertex AI](docs/guide/vertex.md) |
| An Azure AI Foundry resource group | `wardscape collect azure --subscription ID --resource-group NAME` | [Azure](docs/guide/azure.md) |
| Prowler results for the same account | `wardscape scan snapshot.json --prowler FILE` | [AWS account](docs/guide/aws.md#show-prowler-results-next-to-the-findings) |

Every collector writes a snapshot with `-o snapshot.json`, which `scan` reads. What an identity can
reach is read from its policies; see [role access](docs/guide/role-access.md).

## Rules

| Rule | Severity | Reports |
|---|---|---|
| `untrusted_input_to_business_write` | critical | Routes from untrusted input, or a tool that another party controls, to a tool that writes to a business system |
| `untrusted_input_to_external_channel` | high | Routes from untrusted input, or a tool that another party controls, to an external recipient, through an agent that can read non-public data |
| `agent_bypasses_user_permissions` | high | Users who reach non-public data through an agent without having a role on it |
| `identity_with_excess_access` | high | Identities with roles that their agents do not use |
| `irreversible_tool_without_approval` | high | Agents that can take an irreversible action, or run code, without human approval |
| `tool_without_caller_authentication` | high | Tools that write to a business system or send to an outside recipient and take calls from anyone who can reach them, such as a gateway with no inbound authorizer |
| `mcp_server_not_pinned` | high | MCP servers that another party controls, or of unknown origin, without a pinned version |
| `delegation_without_caller_identity` | high | Delegations to an agent that works with its own identity, with no person approving each handover |
| `memory_poisoned_by_untrusted_input` | high | Untrusted content that an agent writes to memory other runs read, when the memory does not keep it apart |
| `memory_without_tenant_isolation` | high | Agent memory that can return another tenant's content |
| `retrieval_without_tenant_isolation` | high | Retrieval that can return another tenant's content |
| `unconfined_code_execution` | high | Tools that run code written by the model and can change any file or reach any host |
| `agent_without_audit_logging` | medium | Agents whose tool calls are not logged |
| `identity_shared_between_agents` | medium | Agents that run as the same identity |
| `model_without_network_restriction` | medium | Model deployments that accept requests from any address |
| `model_without_prompt_attack_filter` | medium | Models used by agents without a filter for prompt attacks |
| `shared_key_access_enabled` | medium | Models and indexes that accept a shared key |
| `untrusted_content_not_separated` | medium | Indexes that mix untrusted content with other content |
| `model_without_request_logging` | low | Model deployments whose requests the platform does not log |
| `model_without_threat_protection` | low | Model deployments whose requests no threat detection service inspects |

Every rule maps to at least one of the OWASP Top 10 for LLM Applications (2025), the OWASP Top 10
for Agentic Applications (2026), MITRE ATLAS and the NIST AI RMF; [coverage](docs/coverage.md) lists the
agentic risks. A mapping shows which risk a finding relates to. It does not establish compliance.

## Reading the results

- **`unknown` is not `pass`.** If a value is missing from the snapshot, the rule says so.
- **A path shows that influence is possible.** It does not prove that an attack succeeds.
- **Provenance is shown for every fact:** `observed` from an API, `declared` by a person or a
  template, or `inferred`.
- **"Most effective single changes"** lists the settings that resolve the most findings at once. It
  does not consider effort.

Current limits: excess access is judged from identity policies and the snapshot only, so bucket
policies and an incomplete snapshot can hide or invent unused access; content returned by the
application's own tools is not yet a source of untrusted input; non-public data is recognized only
in data stores; and controls such as human approval are taken as stated, not assessed.

## Use it in CI

```console
$ uv run wardscape scan wardscape.yaml --format json --fail-on high --fail-on-unknown
```

| Format | Use |
|---|---|
| `text` | Reading in the terminal (default) |
| `json` | Processing with other tools |
| `sarif` | Code scanning services. Results point to the file, not to a line |
| `html` | Sharing a report that opens offline |
| `ocsf` | SIEMs and data lakes: one OCSF Detection Finding event per line |

```yaml
name: wardscape
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      # actions: read # only in private repositories
    steps:
      - uses: actions/checkout@v7
      - uses: mucoze/wardscape@f17818598e1ed9198c6960ce8eda2d6e6aa0c261 # v0.4.0
        with:
          paths: wardscape.yaml
          format: sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: wardscape-results
```

Before you copy the example, read the notes in the [CI guide](docs/guide/ci.md): the required `paths`
input, the checkout step, the permissions, the warning for public repositories and the runner
requirements.

Inputs, the pull request `diff`, the AI bill of materials and accepting a risk are in the
[CI guide](docs/guide/ci.md).

| Exit code | Meaning |
|---|---|
| 0 | The command finished and no requested threshold was met |
| 1 | A finding that is not accepted, or for `diff` a new finding that is not accepted, reached `--fail-on`, or `--fail-on-unknown` was set and the analysis is incomplete |
| 2 | The file could not be read, or the command was used incorrectly |

## Documentation

Guides:

- [Describe your application](docs/guide/manifest.md)
- [Agent code and MCP files](docs/guide/project-files.md)
- [CloudFormation](docs/guide/cloudformation.md)
- [AWS account, AgentCore and Prowler](docs/guide/aws.md)
- [What roles can reach](docs/guide/role-access.md)
- [Google Vertex AI](docs/guide/vertex.md)
- [Azure AI Foundry](docs/guide/azure.md)
- [CI, diff and accepted risks](docs/guide/ci.md)
- [Custom rules](docs/guide/custom-rules.md)
- [The fleet-finance lab](examples/fleet-finance/README.md)

## License

[Apache-2.0](LICENSE)
