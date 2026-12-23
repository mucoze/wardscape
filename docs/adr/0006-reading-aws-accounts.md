# 0006: Read AWS accounts with boto3 as an optional dependency

Status: accepted

## Context

The first live collector reads Amazon Bedrock agents from an AWS account. It needs an AWS SDK,
credentials and network access. Most users who scan manifests or templates need none of these, and
the engine must stay free of cloud SDKs (ADR 0001). The project has no AWS account for testing.

## Decision

- The AWS collector uses boto3. It is an optional dependency (`wardscape[aws]`) and is imported
  only by that collector.
- The collector makes only read-only calls and documents a least-privilege IAM policy.
  Credentials come from boto3's default chain or a named profile and are never stored or logged.
- Facts read from an account are `observed`. A call that fails becomes a gap on the resource.
- Tests use botocore's `Stubber`, which checks requests and responses against the service model
  shipped with botocore. No test or CI job calls AWS.

## Consequences

- Installing wardscape without the extra pulls in no AWS packages.
- Field names are checked against AWS's own service model without an account, but behaviour such
  as pagination limits, throttling and partial permissions is only simulated until the collector
  runs against a real account.
- botocore updates can change the service model; the lock file and Dependabot keep them visible.
