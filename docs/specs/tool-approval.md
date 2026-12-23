# Specification: approval of tool calls

Status: accepted.

## Problem

`Tool.human_approval` is a boolean: a person approves each call, or not. Real applications differ in
who stops a call and how often, and the same tool is approved differently for two agents.

- Open WebUI keeps an approval mode per chat: no approval, a person for each call, or a model that
  decides which calls a person sees. A scheduled automation calls the same tools with nobody present.
- Codex asks only for a command that needs more than the sandbox allows. A person can approve a
  command for the rest of the session or by prefix, and can hand the decision to a model.
- Magentic-One has an approval hook on the agent that runs code. The command-line tool never sets
  it. Its "human in the loop" mode adds a person to the conversation, not an approval step.

With one bit, `false` overstates the risk: the trial reported six critical findings against the
sandboxed shell of Codex. `true` would hide it: a tool whose first call was approved once would
count as approved.

## Scope

- A value for approval on the relationship between an agent and a tool.
- `Tool.human_approval` is removed. Snapshot version 0.5, report version 0.4.
- The three rules that read the attribute, the fixes they propose and the break points.
- The manifest syntax for the value.

## Out of scope

- Sandbox and execution boundary. That is the next specification, and the reason for `some_calls`.
- What the person sees before deciding. Controls are taken as stated.
- Detection after a run, such as a judge model. It is not an approval.

## Design

1. A value for approval on a `can_invoke` relationship:

   | Value | Meaning |
   |---|---|
   | `human` | A person decides every call, outside the model. |
   | `none` | Nothing stops a call. |
   | `model` | A model reviews each call. No person is involved. |
   | `some_calls` | Only some calls reach a person: the first, or those that a model or a policy selects. |

   A relationship without a value means "not known".
2. Only `human` resolves a finding that approval can resolve. No value gives `unknown`. The other
   three fail, and the message names the value instead of saying "without human approval".
3. The value belongs to the relationship, because it varies by agent. In a manifest, an item of
   `tools` is a name or a pair: `tools: [lookup-contract, {update-credit-terms: human}]`.
4. The rule about irreversible tools reports each agent that can call the tool. Its path shows the
   agent and the tool, so that two agents do not share one finding.
5. A fix can name a relationship. A break point shows it as `Credit assistant → Update credit
   terms`.
6. The application digest covers resources and relationships, so the recorded evidence
   (`examples/fleet-finance/evidence.json`) no longer matches. It must come from a new run of the
   lab. The fingerprints of the two tested findings do not change.

## Acceptance criteria

- [x] The three rules pass for `human`, report `unknown` without a value and fail for the other
      three with a message that names the value.
- [x] Two agents that call the same tool with different values are reported separately.
- [x] A snapshot that sets approval on another relationship is rejected, and so is
      `Tool.human_approval`.
- [x] The schema file is regenerated and the examples use snapshot version 0.5.
- [x] Each proposed fix, applied on its own, resolves exactly the findings it claims.
- [x] `evidence.json` comes from a new run of the lab, and its test passes.
- [x] The README explains the four values. The golden files are reviewed, not only regenerated.
- [x] The threat model needs no change: the input is the same.
