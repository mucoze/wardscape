# Roadmap

Phases are completed in order and have no dates. Release numbers are targets, not promises. Plans
can change. The direction is in the [vision](vision.md); open tasks are in [TODO.md](../TODO.md).

## Where it stands

Version 0.2.0 can describe an application in a manifest or read Bedrock agents from templates
and, checked on one sandbox account, from AWS. It finds attack paths and weak settings with 13 rules,
ranks fixes, compares versions in CI, and reports as text, JSON, SARIF or HTML.

What is missing is breadth and continuity: no history, no continuous scan, and collection covers
Bedrock and AgentCore only.

## 1. Alpha 0.2 release

Release 0.2, alpha.

Work:

- Publish the repository

Done: the collector run on a sandbox AWS account, reading IAM permissions, logging and Bedrock
AgentCore; accepted risks with an owner and an expiry; a stable JSON report format with a schema;
changelog, versioning policy and governance files; a release workflow that is prepared and not yet
run; mappings of the rules to the OWASP agentic list, MITRE ATLAS and the NIST AI RMF ([coverage](coverage.md));
Prowler results shown next to findings; reading Bedrock resources from CloudFormation
templates; a `wardscape.yaml` that adds what a template cannot show; read-only collection of Bedrock
agents, knowledge bases and guardrails; a second example application, an IT service desk, on which every rule reports.

Done when: the inventory of a real account matches a manual count, and release 0.2 is out, with PyPI publishing on hold.

## 2. Agents everywhere

Releases 0.3 to 0.5.

Work:

- Model MCP servers, delegation between agents and agent memory
- Collect MCP configurations and agent framework code, then Google Vertex AI and Azure AI Foundry
- Export a CycloneDX AI bill of materials
- Rules for delegation, memory and outside MCP servers

Done when: each OWASP agentic risk has a rule, or a written reason that posture cannot see it.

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
