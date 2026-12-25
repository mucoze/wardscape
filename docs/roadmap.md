# Roadmap

Phases are completed in order and have no dates. Release numbers are targets, not promises. Plans
can change. The direction is in the [vision](vision.md); each phase lists its open work.

## Where it stands

Version 0.2.0 can describe an application in a manifest or read Bedrock agents from templates
and from AWS, checked on one account. It finds attack paths and weak settings with twenty rules,
ranks fixes, compares versions in CI, and reports as text, JSON, SARIF or HTML.

What is missing is breadth and continuity: no history, no continuous scan, and collection covers
Bedrock, AgentCore, Vertex AI, Azure AI Foundry and agent framework code only.

## 1. Alpha 0.2 release

Release 0.2, alpha.

Work:

- Tag and publish release 0.2.0

Done: the published repository, private vulnerability reporting that the security policy points to,
a GitHub Action that runs `wardscape scan` in other projects' CI; the collector run on a sandbox AWS
account, reading IAM permissions, logging and Bedrock AgentCore; accepted risks with an owner and an expiry; a stable JSON report format with a schema;
changelog, versioning policy and governance files; a release workflow that checks and builds the
package, which passed for tag 0.2.0; mappings of the rules to the OWASP agentic list, MITRE ATLAS and the NIST AI RMF ([coverage](coverage.md));
Prowler results shown next to findings; reading Bedrock resources from CloudFormation
templates; a `wardscape.yaml` that adds what a template cannot show; read-only collection of Bedrock
agents, knowledge bases and guardrails; a second example application, an IT service desk, on which every rule reports.

Done when: the inventory of a real account matches a manual count, and release 0.2 is out.

Status: complete on its finish condition. The inventory of the sandbox account matched an AWS CLI
count. Release 0.2.0 is out: tag `v0.2.0` is on the repository, its Release workflow run passed
(build job, with the twine check and the tests), and the GitHub release is published as a
prerelease, titled "wardscape 0.2.0 - alpha".

## 2. Agents everywhere

Releases 0.3 to 0.5.

Work:

- Model MCP servers, delegation between agents and agent memory
- Collect MCP configurations and agent framework code, then Google Vertex AI and Azure AI Foundry
- Export a CycloneDX AI bill of materials (`wardscape bom`)
- Rules for delegation, memory and outside MCP servers

Done when: each OWASP agentic risk has a rule, or a written reason that posture cannot see it.

Status: complete on its finish condition. Each of the ten OWASP agentic risks has a rule or a
written reason ([coverage](coverage.md)). Done: MCP servers, delegation and agent memory in the
model; collection of MCP configurations, OpenAI Agents SDK and CrewAI code, Google Vertex AI and
Azure AI Foundry, the last two tested with recorded responses; `wardscape bom`; four rules for
delegation, memory and outside MCP servers, and three for the network exposure, request logging
and threat protection of model deployments. Live read-only tests done against a Google Cloud
project and an Azure AI Foundry account; the Azure test found that
projects named `account/project` were skipped and that an account without `disableLocalAuth` left
key access unknown, both fixed. Also done: readers for LangGraph and LangChain, Claude Agent SDK,
Strands Agents and Google ADK code, and `wardscape mcp-tools`, which saves one local MCP server's
tool list.

Open:

- Read VPC Service Controls and Cloud Audit Logs for Vertex AI, which need folder and organization
  reads (out of scope for now)
- Read more agent frameworks: Pydantic AI, LlamaIndex, Microsoft Agent Framework, smolagents,
  AutoGen and Semantic Kernel

## 3. Continuous posture

Releases 0.6 to 0.9.

Work:

- Many accounts and regions per run, and history with new, fixed and returning findings
- An organization policy file and a stable API for custom rules
- OCSF output for SIEMs
- More attack variants through garak or PyRIT, and a reference application that runs in containers

Done: a local lab for two attack paths, with and without protection.

Done when: a scheduled CI job scans an organization and reports what changed since the last run.
A test that does not succeed is never reported as proof of safety.

## 4. Version 1.0: an open specification

Release 1.0.

Work:

- Publish the snapshot format as an open specification with conformance tests
- A reviewed rule catalog, and maintainers from two organizations
- An independent security review, the OpenSSF Best Practices badge, and measured performance
  limits

Done when: another tool writes the snapshot format, and other organizations run wardscape in
production.

## Decided late

- **Server.** A self-hosted server with a web view is decided after 1.0 ([ADR 0008](adr/0008-product-scope.md)).

## Out of scope

- Blocking requests at runtime
- Declaring an application compliant or safe
- Collecting prompts, document contents or secrets
- Scanning model files and discovering shadow AI; results from tools that do come in as imports
