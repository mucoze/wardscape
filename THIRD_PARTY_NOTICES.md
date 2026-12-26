# Third-party notices

This repository contains no copied or adapted third-party source code, apart from the Apache
License text in `LICENSE`.

Control identifiers and titles in `src/wardscape/compliance/owasp_llm.yaml` refer to the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/).

Control identifiers and titles in `owasp_agentic.yaml`, `mitre_atlas.yaml` and `nist_ai_rmf.yaml`
refer to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/), the
[MITRE ATLAS](https://atlas.mitre.org/) techniques, and the NIST AI Risk Management Framework 1.0
and its generative AI profile (NIST AI 600-1). Their descriptions are not copied. The ATLAS data
repository's `LICENSE` file is Apache-2.0 (read on 22 December 2026), and only technique
identifiers and names are used. Source: <https://github.com/mitre-atlas/atlas-data>, file
`dist/v6/ATLAS-2026.11.yaml`, release 2026.11. Copyright 2021-2026 MITRE. The ATLAS names of
sub-techniques are prefixed with the name of their technique.

`CODE_OF_CONDUCT.md` is adapted from the
[Contributor Covenant](https://www.contributor-covenant.org/) version 2.1, created by Coraline Ada
Ehmke and released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Source:
<https://github.com/EthicalSource/contributor_covenant>, file
`content/version/2/1/code_of_conduct.md` at commit `b1b0a0f28b68717456ef4f93566356d14730cb82`
(5 July 2025), whose `LICENSE.md` is the CC BY 4.0 legal code and whose `README.md` applies it
(read on 22 December 2026). The only change is the contact method in the Enforcement section, which
names the maintainer's GitHub profile instead of an email address.

The test fixtures `tests/unit/vertex/floorSetting.json` and `floorSetting-block.json` adapt the
request bodies of code samples in Google Cloud's Model Armor guides
[Model Armor integration with Vertex AI](https://docs.cloud.google.com/model-armor/model-armor-vertex-integration)
and [Configure floor settings](https://docs.cloud.google.com/model-armor/configure-floor-settings).
Google licenses the code samples of those pages under the Apache License 2.0 and their text under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (read on 24 December 2026). The changes
add the response fields `name`, `createTime` and `updateTime`, a project id, and canary values in
fields that the collector drops. The role names, titles, descriptions and permission lists in
`tests/unit/vertex/aiplatform.user.json`, `aiplatform.viewer.json` and
`aiplatform.reasoningEngineServiceAgent.json` are those that
[Google's IAM reference](https://docs.cloud.google.com/iam/docs/roles-permissions/aiplatform) gives,
released under CC BY 4.0 (read on 24 December 2026). The changes put a canary value in front of
each description and add the fields `stage` and `etag`. Copyright Google LLC.

The `ocsf` output format writes events for the [OCSF](https://schema.ocsf.io/) 1.10.0 Detection
Finding class. The OCSF schema repository, `ocsf/ocsf-schema`, is licensed under Apache-2.0 (its
`LICENSE` file, read on 26 December 2026). Only attribute names and numbers are used; no schema
file, description or sample is copied.

Record any future material here as described in
[ADR 0004](docs/adr/0004-third-party-material.md). Installed dependencies keep their own licenses.
