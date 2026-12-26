# Read Amazon Bedrock resources from CloudFormation

If you deploy Bedrock agents with CloudFormation or the AWS CDK, wardscape can read the template
instead of a manifest. It needs no AWS account and makes no network connection:

```console
$ uv run wardscape collect cloudformation examples/bedrock-assistant/template.yaml -o snapshot.json
$ uv run wardscape scan snapshot.json
```

For the CDK, run `cdk synth` and pass a template from `cdk.out/`. The collector reads agents, their
models, roles, action groups and guardrails, knowledge bases and their data sources. It reads only
the properties it needs, and never instructions, prompts, descriptions, parameter values, function
code or environment variables.

| Template | Snapshot |
|---|---|
| `RequireConfirmation` of the functions in an action group | Approval: `human` if every function needs it, `some_calls` if some do, `none` otherwise |
| A guardrail with a `PROMPT_ATTACK` filter on the input | The agent's model filters prompt attacks |
| A `WEB` data source, or the web crawler connector of a managed knowledge base | Untrusted input that the knowledge base ingests |
| `AMAZON.CodeInterpreter`, `ANTHROPIC.Bash`, `ANTHROPIC.Computer` | A tool that runs code, with unknown limits |
| `ANTHROPIC.TextEditor` | A tool that writes files |
| A built-in action group, such as `AMAZON.CodeInterpreter` | A tool with origin `platform` |
| `RETURN_CONTROL`, or a Lambda function in the template | A tool with origin `application` |
| A Lambda function outside the template | A tool of unknown origin, with a gap |
| `MemoryConfiguration` with `SESSION_SUMMARY` | Agent memory that the agent reads and writes. Its `scope` is a gap, because the application chooses the `memoryId` of each call |

A data source of a managed knowledge base (`MANAGED_KNOWLEDGE_BASE_CONNECTOR`) maps by the `type` in
its `ConnectorParameters`, as for [`collect bedrock`](aws.md#read-amazon-bedrock-agents-from-an-aws-account).
The template states these parameters in the camelCase keys of the Bedrock API, such as `type` and
`connectionConfiguration.seedUrls`. A connector that is not mapped, such as Box, gives a gap.

Bedrock asks the application to confirm a call, and an application that confirms automatically
defeats the confirmation. The template cannot show that. Who may call an agent, and what its tools
read and write, are not in the template either. They appear as collection gaps, so the report is
incomplete. A template with a `Transform` gives one more gap, because the deployed resources can
differ.

An `AWS::GuardDuty::Detector` in the template sets whether threat detection watches each agent's
model (`threat_protection`): true when the detector is on and lists `AI_PROTECTION` as `ENABLED`,
false when it is off or lists it as `DISABLED`. Without a detector, or with one that does not state
AI Protection, it is a gap, because the account's detector decides. Model invocation logging
(`request_logging`) has no resource type, and Bedrock has no network setting for a model
(`network_exposure`), so both are gaps; [`collect bedrock`](aws.md#read-amazon-bedrock-agents-from-an-aws-account)
reads the logging and the detector from the account.

AgentCore runtimes, gateways and gateway targets in a template are not read. Each gives a gap, such
as `agent/SupportRuntime`, that a manifest does not close.
[`collect bedrock`](aws.md#agentcore-runtimes-and-gateways) reads them from the account.

The inline policies of the roles in the template, and `AWS::IAM::ManagedPolicy` and
`AWS::IAM::Policy` resources that attach to them, give the access of each role to the knowledge
bases, S3 buckets of data sources, models and Lambda functions of action groups in the template.
See [Read what roles can reach](role-access.md).
