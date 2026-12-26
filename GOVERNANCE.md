# Governance

wardscape is alpha software (0.2), in phase 3 of the [roadmap](docs/roadmap.md). This page says who
decides and how. It will change as the project gains maintainers.

## Roles

- **Contributor:** anyone who opens an issue, a pull request or a discussion. Contributors follow
  the [Code of Conduct](CODE_OF_CONDUCT.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
- **Maintainer:** a person with merge rights. The project has one maintainer today, the project
  founder. Maintainers review changes, cut releases and enforce the Code of Conduct.

## Decisions

- Most changes are decided in review of the pull request. A maintainer merges when the checks in
  [AGENTS.md](AGENTS.md) pass and the change follows the rules there.
- A large change needs a short specification first, and a choice that is costly to reverse needs an
  [architecture decision](docs/adr). Both are discussed in the open before the code is merged.
- The [vision](docs/vision.md) and the rules that must hold in [AGENTS.md](AGENTS.md) change only
  through a pull request that says so in its title.
- While there is one maintainer, that person decides when reviewers disagree. They give the reason
  in the pull request.

## Becoming a maintainer

A contributor who has had several non-trivial changes merged and who reviews others' work well may
be invited by the existing maintainers. Maintainers agree by consensus. Merge rights are removed on
request or after a long absence.

## Conduct and security reports

- Conduct concerns go to the maintainer, contacted through GitHub as the
  [Code of Conduct](CODE_OF_CONDUCT.md) describes. A maintainer who is the subject of a report takes
  no part in handling it.
- Vulnerabilities follow the [security policy](SECURITY.md).

## Releases

Maintainers decide when to release and follow the policy in [docs/versioning.md](docs/versioning.md).

## Changing this page

Open a pull request.
