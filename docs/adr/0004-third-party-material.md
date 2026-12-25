# 0004: Control the use of third-party material

Status: accepted

## Context

Other security tools solve related problems. Their code, rule descriptions and compliance content
can carry different licenses, even within one repository.

## Decision

- Learn from other projects, but write an independent implementation by default.
- Support for another tool's output means reading files the user produced with that tool. Refer to
  its check identifiers and do not copy its rule logic or descriptions.
- Before copying or adapting anything, verify the license of the specific file. If it is unclear
  or incompatible with Apache-2.0, do not use it.
- For permitted copies, keep copyright and license notices, carry over applicable `NOTICE`
  content, state the changes in the file, and record the source URL, commit and license in
  `THIRD_PARTY_NOTICES.md`.
- CI checks the licenses of runtime dependencies and allows only Apache, BSD, MIT, PSF, ISC and MPL 2.0.

## Consequences

Reviewers must ask about the origin of unfamiliar code. Some features take longer to build.
