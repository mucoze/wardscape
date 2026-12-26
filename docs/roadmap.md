# Roadmap

Phases are completed in order and have no dates. Release numbers are targets, not promises. Plans
can change. The direction is in the [vision](vision.md); each phase lists its open work.

## Where it stands

Version 0.3.0 can describe an application in a manifest, or read agents from templates, AWS,
Google Vertex AI, Azure AI Foundry, MCP configurations, saved MCP tool lists and agent framework
code of twelve frameworks: OpenAI Agents SDK, CrewAI, LangChain, LangGraph, Claude Agent SDK,
Strands Agents, Google ADK, Pydantic AI, Microsoft Agent Framework, smolagents, LlamaIndex and
Semantic Kernel. It finds attack paths and weak settings with twenty rules, ranks fixes, compares
versions in CI, reports as text, JSON, SARIF, HTML or OCSF, and writes a CycloneDX bill of materials.

Release 0.3.0 adds six features of phase 3: finding history, OCSF output for SIEMs, an organization
policy with custom rules, several AWS accounts in one run, the container lab with PyRIT variants, and
a weekly scan example. Phase 2 is closed. Phase 3 is open: the beta closes it.

## 1. Alpha 0.2 release

Release 0.2, alpha.

Work: none open.

Done: the published repository, private vulnerability reporting that the security policy points to,
a GitHub Action that runs `wardscape scan` in other projects' CI; the collector run on a sandbox AWS
account, reading IAM permissions, logging and Bedrock AgentCore; accepted risks with an owner and an expiry; a versioned JSON report format with a schema;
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

Shipped in releases 0.2.0 and 0.2.1.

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
tool list. Released in 0.2.1: readers for Pydantic AI, Microsoft Agent Framework, smolagents,
LlamaIndex and Semantic Kernel code. Phase 2 closes with 0.2.1.

Open: none.

Kept gap: AutoGen. Microsoft has archived it, and the project left it as a gap; a file that imports
it gives the gap `frameworks`.

## 3. Continuous posture

Releases 0.3 to 0.9, then a beta that closes the phase.

Work:

- Run the Vertex AI reads of VPC Service Controls and of the audit configuration above a project
  against a real Google Cloud organization, which needs one; they are tested on recorded responses
  (moved from phase 2)

Done: a local lab for two attack paths, with and without protection; finding history, where
`wardscape scan --history FILE` labels each failure new, returning or unchanged against the previous
run, lists what stopped failing and records the run, with a `history-dir` input for the Action
([specification](specs/finding-history.md)); and `wardscape scan --format ocsf`, which prints OCSF Detection Finding events for SIEMs ([specification](specs/ocsf-output.md)); and several AWS accounts in one run, with one `--profile` per account ([specification](specs/aws-accounts.md)); and an organization policy file that can only make a run stricter (`--policy`) with custom rules written as data (`--rules`) ([specification](specs/policy-and-custom-rules.md)); and the fleet finance lab as a reference application in containers on an internal network, run with Podman or Docker ([specification](specs/container-lab.md), [ADR 0016](adr/0016-lab-in-containers.md)); and 20 PyRIT variants of each of the two injections, rule-based and written by the local model, scored by the application's recorded actions ([specification](specs/pyrit-variants.md)); and a weekly scan example in which the Action reads AWS accounts with no stored key ([specification](specs/scheduled-scan.md)); and the reads of VPC Service Controls perimeters and of the audit configuration of folders and the organization for Vertex AI, which set the network exposure and request logging of a model on a public endpoint ([specification](specs/vertex-collector.md)).

Released in 0.3.0, an alpha: everything in the Done paragraph above after the local lab, which shipped in 0.2.0. The beta closes phase 3.

Done when: a scheduled CI job scans an organization and reports what changed since the last run.
Status: partly met. A scheduled job reports what changed since its last run for each file it scans,
through the history file, and one run can read several AWS accounts, and a policy file and custom
rules can be given. The weekly scan example was tested and works.
A test that does not succeed is never reported as proof of safety.

Closed by: the beta, released once the finish condition above holds. From the beta on, the snapshot
and report formats change only by addition. Additions still follow the [versioning](versioning.md)
rules, so a new snapshot attribute still raises `schema_version`.

## 4. Version 1.0: an open specification

Release 1.0.

Work:

- Publish the snapshot format as an open specification with conformance tests
- A reviewed rule catalog
- Maintainers from two organizations, and an independent security review

Done when: all four checks in [What 1.0 means](vision.md#what-10-means) hold:

- The snapshot format is published as an open specification with conformance tests.
- Another tool writes the snapshot format.
- Other organizations run wardscape in production.
- Maintainers come from two organizations, and an independent security review has been done.

## Decided late

- **Server.** A self-hosted server with a web view is decided after 1.0 ([ADR 0008](adr/0008-product-scope.md)).

## Out of scope

- Blocking requests at runtime
- Declaring an application compliant or safe
- Collecting prompts, document contents or secrets
- Scanning model files and discovering shadow AI; results from tools that do come in as imports
