# Specification: an animated architecture diagram for the README

Status: accepted.

## Problem

The README explains the pipeline in words only. A reader cannot see how metadata becomes a
snapshot, a graph and a report, or what one critical route looks like inside it. A static
box-and-arrow picture would show the pipeline but not the hop-by-hop route that answers the
README's opening question.

## Scope

- One GIF, `docs/images/architecture.gif`: 1200x675, 12 s, 15 fps, opaque, looping, under 3 MB.
  Sources light in turn, a packet moves through Snapshot and Graph and rules to Report, the route
  from Customer email to Credit API is traced, and it ends on that route marked CRITICAL.
- One still, `docs/images/architecture.png`: the critical frame, for places that cannot play a GIF.
  The README does not use it yet.
- `scripts/architecture_demo.html` draws the animation; its state is a function of a frame number.
- `scripts/build_architecture_demo.py` captures every frame and encodes the files.
- One Markdown image line and two sentences in the README, after the intro, with no new heading.

## Out of scope

- The optional context inputs (attack-test results, Prowler results, accepted risks, policy and
  history), which never change a finding.
- The human-approval fix as an ending.
- A reduced-motion variant; the README uses the GIF alone.
- Running the script in CI or in the gate.

## Design

1. **Determinism.** Chrome draws frame N from the number alone and repaints the whole page for
   each frame, so a rebuild gives the same files. The last frame equals the first, so the loop
   does not jump.
2. **New external dependency.** Playwright (`>=1.49,<2`) is declared in the script's inline
   metadata and run with `uv run scripts/build_architecture_demo.py`. It is not a project
   dependency and is not installed by `uv sync`. It drives the installed Google Chrome, so no
   browser is downloaded. ffmpeg and ffprobe are found through `FFMPEG` and `FFPROBE` or `PATH`.
3. **Layout checks.** Before capture the page checks that every text is at least 22 px, fits its
   box and overlaps no other text. The script then checks size, frame count, size limit and loop.
4. **Safety.** The diagram uses the fictional fleet-finance example only. It reads no files other
   than the HTML and makes no network request.
5. **Accessibility.** Every red element also has a shape cue. The README alt text describes the
   whole sequence.

## Acceptance criteria

- `uv run scripts/build_architecture_demo.py` reproduces both files byte for byte.
- The GIF has 180 frames, and its first and last frames are identical.
- The README link test finds `docs/images/architecture.gif`.
- The AGENTS.md gate passes.
