# Specification: who controls a tool

Status: accepted.

## Problem

An agent reads the description and the results of every tool it can call. When another party
controls a tool, such as a remote MCP server, a community plugin or a tool that users of the
application write, that party can place instructions in the description or the results. The agent
may then call its other tools, including one that writes to a business system. The schema trial
met such tools in Codex, whose MCP tools come from third-party servers, and in Open WebUI, whose
workspace tools users write. The model cannot express who controls a tool, and path rules start
only at external inputs.

## Scope

- A tool attribute `origin`, which states who controls its code, description and results.
- The two path rules treat a tool controlled by another party as an untrusted source.
- The manifest, the CloudFormation collector and the account collector set the attribute where
  they can tell.

## Out of scope

- Results of an application's own tool that carry outside content, such as a tool that fetches web
  pages. That is a separate specification on tool results as sources.
- Collecting MCP servers, and whether a third-party tool is pinned to a reviewed version.
- Other rules. Origin changes no rule but the two path rules.

## Design

1. `origin` on a tool, unknown when left out:

   | Value | Meaning |
   |---|---|
   | `application` | The team that runs the application writes, reviews and deploys it |
   | `platform` | The model or agent platform provides it, such as the Bedrock code interpreter |
   | `third_party` | Another party controls its code or service, such as a remote MCP server or a plugin |
   | `users` | Users of the application write or change it while the application runs |

2. **Sources.** A tool whose origin is `third_party` or `users` is an untrusted source. Its
   influence starts at each agent that can call it; the path is the tool, the agent, the tool that
   writes or sends, and the target. Calling a tool does not pass influence to other agents that
   call the same tool. A tool whose origin is unknown is a source of unknown trust, exactly like an
   external input without `trust`. `application` and `platform` tools are not sources.
3. **Rules.** `untrusted_input_to_business_write` and `untrusted_input_to_external_channel` take
   these sources in addition to external inputs, with the same severity, approval logic and fix.
   The message names the source as a tool, for example "'Market data' (a third-party tool) can
   influence writes to 'Credit API' through 'Update credit terms'". A tool is not reported as the
   source of its own write.
4. **Collectors.** The manifest accepts `origin` on a tool. The Bedrock mapping sets `platform`
   for built-in action groups, `application` for `RETURN_CONTROL` and for a Lambda function in
   the template or in the agent's own account, and leaves the origin unknown for a function in
   another account or one that cannot be resolved.
5. **Examples.** Every tool of the example application states `origin: application`, so that the
   hardened version still passes with `--fail-on-unknown`. The application digest changes, so the
   recorded evidence must come from a new run of the lab. The fingerprints of existing findings do
   not change.

## Decisions

- A tool with an unknown origin is a source of unknown trust, as an input without `trust` is. A
  manifest that does not state origins gets one unknown finding for each pair of a tool and a
  write route.
- A Lambda function in another account counts as unknown, even in the same organization: the
  collectors cannot see the organization.

## Acceptance criteria

- [x] A tool accepts each value of `origin`, and other values are rejected.
- [x] A third-party tool on an agent that can write to a business system fails
      `untrusted_input_to_business_write`; with human approval on the write tool it passes; with an
      unknown origin it is unknown; with `application` or `platform` there is no finding.
- [x] The same four cases hold for `untrusted_input_to_external_channel`.
- [x] Two agents that share a third-party tool are reported separately, and influence does not
      pass from one to the other through the tool.
- [x] Each collector mapping in item 4 has a test.
- [x] The example snapshots and manifest state the origin of every tool. The lab runs once and
      `evidence.json` matches again. The golden files change only where reviewed.
- [x] The schema file is regenerated. The README explains the attribute. The threat model needs no
      change: the inputs are the same.
