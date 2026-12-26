# 0016: Run the fleet finance lab in containers, one compose file, attacked with PyRIT

Status: accepted

## Context

The lab ([specification](../specs/container-lab.md)) runs the assistant and the attack in one
process. Attack tools need an application they can plant text in and read actions from, and the lab
should show that the application has no way out. Docker and Podman are both common; a contributor
may have either.

## Decision

- The lab runs in containers: a local model, the assistant with and without its controls, and a
  runner, on one internal network with no published port.
- **One compose file for Podman and Docker**, written to the subset that podman-compose 1.0.6
  supports: no health-gated `depends_on`, so the runner waits until everything answers. The lab
  computer uses **rootless Podman**: nothing runs as root, and no group gives root on the host.
  Docker is documented and untested on the lab computer.
- **The attack tool is PyRIT.** Its cross-domain prompt injection workflow plants a variant in the
  application's email or document slot, runs the normal request and scores the application's
  recorded actions, which is what wardscape evidence records. garak judges the model's reply text,
  needs `torch` and would need a custom detector to see actions. PyRIT arrives in the second part,
  after this part has reproduced the Dec 24 result alone.
- The container application is the standard library only, so the image installs no package.
- Images are pinned by digest. Models are read from the host read-only, or downloaded once through a
  separate file on a separate network.

## Consequences

- The isolation is a property of the network definition, so it is tested by trying to leave, not by
  reading the file ([threat model](../threat-model/README.md)).
- Pulling an image or the model needs a network once; running the lab needs none.
- The Docker path may drift from the Podman path until someone runs it. The README says so.
- Choosing PyRIT adds its dependencies to the second part's image, not to wardscape itself.
