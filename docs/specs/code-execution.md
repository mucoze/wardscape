# Specification: code execution and its boundary

Status: accepted.

## Problem

`ToolEffect` knows `read`, `write` and `irreversible`. It has no value for a tool that runs code
written by the model, and no place for the boundary that limits what that code can reach. Four of
the five applications in the trial have such a tool.

- Codex runs commands in a sandbox. By default the code may change only the working directory and
  cannot use the network. Some paths, among them `.git/hooks`, stay protected.
- Magentic-One runs code in a container, but mounts the whole working directory read-write and does
  not isolate the network.
- Open WebUI loads tools written by users into the process of the backend, with all its access. A
  sandbox exists and is switched off by default.
- browser-use runs the Python of the model in the process of the user.

The trial had to describe all four as `irreversible`, which says nothing about what they can reach.
Two rules then gave wrong answers. `identity_with_excess_access` derived the access the tool needs
from its declared lists and reported "has admin, needs read" in four applications. The rule on
approval could not tell a confined shell from one with full access.

## Scope

- A `ToolEffect` value `code_execution`.
- Two attributes of a tool that state the boundary: `file_access` and `network_access`.
- A new rule that reports a tool whose code is not confined.
- The two rules that gave wrong answers.

## Out of scope

- What the code can read. A tool lists what it reads like any other tool.
- How the boundary is enforced. Controls are taken as stated.
- Severity that depends on what a path reaches.
- Whether a person sees a call. That is the approval value of the relationship.

## Design

1. `effect: code_execution` means that the tool runs code or commands written by the model, so its
   effect cannot be listed as reads and writes.
2. Two attributes of a tool, each "not known" when left out:

   | Attribute | Values |
   |---|---|
   | `file_access` | `none`: the code cannot change files. `limited`: only files inside roots that the application defines. `full`: any file its identity can change. |
   | `network_access` | `blocked`: the code cannot open a connection. `restricted`: only to hosts that the application allows. `open`: any host. |

3. New rule `unconfined_code_execution`, severity high, for each such tool that an agent can call.
   - It fails when `file_access` is `full` or `network_access` is `open`, and the message says
     which of the two holds.
   - It is `unknown` when neither fails and a value is missing.
   - It passes when files are `none` or `limited` and the network is `blocked` or `restricted`.
   - It proposes no fix. Limiting one attribute alone does not resolve a finding that fails on
     both. The remediation text names both ways: confine the code, or have a person approve each
     call.
4. The rule on approval treats `code_execution` like `irreversible`, and its message says that the
   agent can run code through the tool.
5. `identity_with_excess_access` reports `unknown` for an identity that runs such a tool, naming
   the tool. The access that arbitrary code needs cannot be derived from lists.
6. The rule maps to OWASP LLM06 (Excessive Agency).
7. The example application has no such tool, so the snapshots, the application digest and the
   recorded evidence do not change.

## Acceptance criteria

- [x] A tool accepts the new effect and both attributes. Other values, and the attributes on
      another kind of resource, are rejected.
- [x] The new rule passes, fails and reports `unknown` as described, for every combination of the
      two attributes.
- [x] The new rule ignores a tool that no agent can call, and it has a framework reference.
- [x] The rule on approval reports a tool with `code_execution` like one with `irreversible`.
- [x] `identity_with_excess_access` reports `unknown` and names the tool.
- [x] The schema file is regenerated. The golden files do not change. The README lists the rule
      and explains the values.
- [x] The threat model needs no change: the input is the same.
