# Vision

## Vision

Every team that runs AI agents knows how far untrusted content can reach in its systems, and what
stops it.

## Purpose

wardscape is the open, vendor-neutral AI security posture management (AI-SPM) tool for AI agents
and the systems they can change. It turns metadata from clouds and code into one open snapshot,
finds attack paths in it, and hands the results to tools that teams already use.

wardscape promises three things:

- It reads metadata only: never prompts, document contents or secrets.
- Deterministic code decides every finding. A language model never does.
- It never reports a pass for something it could not see. Missing data is `unknown`.

## Who it serves

- **Platform and security engineers** who run agents and need to know what an agent can reach.
- **Application security teams** who gate releases in CI with the diff command and SARIF.
- **Auditors** who map findings to standards such as the OWASP lists, MITRE ATLAS and the NIST AI
  Risk Management Framework.

## How it works

1. **Collect.** Read manifests that teams write, CloudFormation templates and AWS accounts. Later
   phases add more platforms.
2. **Snapshot.** Store what was found in an open, versioned format with provenance on each fact.
3. **Graph and rules.** Find paths from untrusted input to business writes and leaks, and evaluate
   settings. Rules are code and are tested for pass, fail and `unknown`.
4. **Ranked fixes.** List the single changes that resolve the most findings, and block new findings
   in CI.
5. **Evidence and context.** Show results from attack tests and from other scanners next to the
   findings. They never change a finding's status, severity or the exit code
   ([ADR 0007](adr/0007-findings-from-other-tools.md)).

## Principles

The rules that every change must follow are in [AGENTS.md](../AGENTS.md). In short: the engine
touches no files, networks or cloud SDKs; collected text is untrusted; attack tests run only
locally against fake systems; and no check is weakened to make it pass.

## Positioning

wardscape is an open alternative to commercial AI-SPM for the part those products are known for,
discovery plus attack paths. As far as the project's research found, no other open-source project combines AI
inventory with agent attack-path analysis.

The scope is the agent posture core. Other areas, such as scanning model files or discovering
shadow AI from network logs, come in through imports and exports
([ADR 0008](adr/0008-product-scope.md)).

## Standards

wardscape maps findings to the OWASP Top 10 for LLM Applications (2025), the OWASP Top 10 for
Agentic Applications (2026), MITRE ATLAS, and the NIST AI RMF and its generative AI profile
(AI 600-1). The EU AI Act is context only. Standards are cited by identifier and title, per
[ADR 0004](adr/0004-third-party-material.md). A mapping helps people find relevant findings; it is
never a claim that an application complies.

## What 1.0 means

Release 1.0 is reached when the checks of phase 4 in the [roadmap](roadmap.md) hold:

- The snapshot format is published as an open specification with conformance tests.
- Another tool writes the snapshot format.
- Other organizations run wardscape in production.
- Maintainers come from two organizations, and an independent security review has been done.

## Non-goals

- Blocking requests at runtime.
- Declaring an application compliant or safe.
- Collecting prompts, document contents or secrets.
- Deciding findings with a language model.
- Scanning model files or discovering shadow AI. Results from tools that do so can be imported.
