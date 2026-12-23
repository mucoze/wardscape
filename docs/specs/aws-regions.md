# Specification: collect several AWS regions in one run

Status: accepted.

## Problem

`wardscape collect bedrock` reads one region. Bedrock agents live per region, and a team that runs
agents in `eu-central-1` and `us-east-1` must collect each and scan them apart, so no finding can
span them. Bedrock ids are unique only within a region, so merging two snapshots by hand can make
two agents collide.

## Scope

- `--region` may repeat: `--region eu-central-1 --region us-east-1`. One snapshot holds all of them.
- Keys carry the region, so two regions never collide.
- A region that cannot be read becomes a gap that names the region and the operation.
- The resource limit applies to the whole run.
- The snapshot source names every region.

## Out of scope

- Several accounts or profiles in one snapshot.
- An option for all enabled regions (see Decisions).
- Relationships between regions. A cross-region reference stays an external reference.

## Design

1. **Keys.** Every key the account collector builds is `<region>/<id>`: the agent
   `agent/eu-central-1/ABCDEFGHIJ`, its model `model/eu-central-1/ABCDEFGHIJ`, the tool
   `tool/eu-central-1/ABCDEFGHIJ/<actionGroupName>`, the knowledge base
   `index/eu-central-1/<knowledgeBaseId>`, its content `input/eu-central-1/<dataSourceId>`, and
   guardrails likewise. The region is present also when one region is collected, so adding a region
   later never renames an agent, model, tool or knowledge base (only the application node, which
   nothing reads, changes its name) and fingerprints and baselines stay valid. Names,
   IAM roles (`identity/<role name>`) and Lambda functions (keyed by ARN, which holds the region) are
   unchanged. The CloudFormation collector and the manifest do not use regions; their keys are
   unchanged.
2. **Several regions.** The collector reads the regions in sorted order, repeated values once. The
   application is `bedrock-<region>` for one region and `bedrock-<region>+<region>` for several.
   The snapshot source is `bedrock:<region>` or `bedrock:<region>,<region>`, sorted.
3. **Region names.** A region must match `[a-z]{2,}(-[a-z]+)+-[0-9]+`. Anything else stops the command
   with exit code 2 and an error that does not repeat the value, because the name becomes part of
   keys and gap scopes.
4. **A region that fails.** A call that fails for one resource stays a gap on that resource, as
   before. If a region stops as a whole, for example it is not enabled for the account
   (`UnrecognizedClientException`, `InvalidClientTokenId`) or its endpoint cannot be reached, the
   collector adds the gap `region/<region>.collected` with the reason `<operation>: <code>` and
   continues with the other regions. If `ListAgents` or `ListKnowledgeBases` is denied, the gap is
   `region/<region>.agents` or `region/<region>.knowledge_bases`, as before but with the region in
   the scope. If every region fails, the command stops with exit code 2 and the first error. With
   one region the behaviour is as before. A gap is never a pass: a region with a gap has an unknown
   result for what it holds.
5. **Limit.** `MAX_RESOURCES` counts agents and knowledge bases of all regions together. Regions
   are read in sorted order, so the same account always gives the same cut. The gap is
   `region.limit`; its reason is unchanged.
6. **Manifest supplement.** A manifest entry names the collected id, so it must carry the region:
   `agents: {eu-central-1/ABCDEFGHIJ: ...}`. A manifest written for the earlier single-region keys
   (`ABCDEFGHIJ`) would otherwise match nothing and be kept as a declared agent next to the
   collected one. When the collected snapshot comes from `bedrock:` and a manifest entry matches no
   collected id but equals one with the region removed, the command stops with exit code 2 and
   names the entry and the qualified id, or ids when the agent id exists in several regions. An
   entry that matches nothing in either form stays declared, as in the supplement specification.
7. **Permissions.** No new permission. The IAM policy in the README is region independent; its
   resource scope may name each region.

## Threat model

A longer run reads more of an account and can be cut by the limit, which is a gap. A region name is
user input that becomes part of ids, so it is validated and never echoed in errors. A region that
is not enabled must not look like an empty region: item 4.

## Decisions

- **No `--all-regions`.** It needs `ec2:DescribeRegions` or `account:ListRegions`, a permission that
  nothing else uses, and it makes a scan's scope depend on account settings. Most regions are not
  enabled or offer no Bedrock agents, so each would add a gap. Naming regions keeps the scope
  reviewable. Reconsider if users ask.
- **The region is always in the key**, not only with several regions. The alternative keeps old keys
  for one region but renames every resource when a second one is added.
- **Breaking, before 0.2.** Keys of the account collector change for existing snapshots, manifests
  and baselines. The project is alpha and has no release; the break is stated in the README.

## Acceptance criteria

- [x] Stubbed collection of two regions, one denied, gives the other region's resources and a gap
      that names the denied region and operation.
- [x] The same agent id in two regions gives two agents, two models and two tools with distinct ids.
- [x] The source names every region; one region gives `bedrock:<region>`.
- [x] The limit applies across regions.
- [x] A manifest with region keys supplements a snapshot and closes gaps; one with old keys fails
      with a message naming the qualified id.
- [x] Golden files are reviewed, not regenerated to pass.
- [x] README (command, policy), threat model and `bedrock-api-collector.md` are updated.
