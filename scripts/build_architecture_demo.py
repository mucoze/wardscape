#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright>=1.49,<2"]
# ///
"""Build docs/images/architecture.gif and docs/images/architecture.png.

Run from anywhere in the repository:

    uv run scripts/build_architecture_demo.py

Besides the Python package above, the build needs three programs:

- Google Chrome, installed. Playwright drives it with channel="chrome", so no
  browser is downloaded.
- ffmpeg, which turns the frames into a GIF with palettegen and paletteuse.
- ffprobe, which reads the GIF back for the checks at the end.

ffmpeg and ffprobe are taken from the FFMPEG and FFPROBE environment variables,
or else from PATH.

The animation is scripts/architecture_demo.html. Its state is a function of a
frame number that this script injects, so every run gives the same frames.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "scripts" / "architecture_demo.html"
OUTPUT = ROOT / "docs" / "images"
WIDTH, HEIGHT = 1200, 675
MAX_BYTES = 3 * 1024 * 1024

# Draw one frame and make Chrome repaint the whole picture. Chrome otherwise
# repaints only the area that changed, and edges at the border of that area can
# differ by one shade, so equal states would give unequal frames.
REPAINT = """frame => {
  renderFrame(frame);
  const stage = document.getElementById("stage");
  stage.style.display = "none";
  stage.getBoundingClientRect();
  stage.style.display = "";
}"""


def program(name: str, variable: str) -> str:
    path = os.environ.get(variable) or shutil.which(name)
    if not path:
        sys.exit(f"{name} was not found. Put it on PATH or set {variable}.")
    return path


def capture(frames: Path) -> tuple[int, int, int]:
    """Write one PNG per frame and return the frame rate, count and highlight frame."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": WIDTH, "height": HEIGHT}, device_scale_factor=1)
        page.goto(SOURCE.as_uri())
        page.evaluate("document.fonts.ready.then(() => true)")
        problems = page.evaluate("layoutProblems()")
        if problems:
            sys.exit("The layout breaks the readability rules:\n" + "\n".join(problems))
        fps, count, highlight = page.evaluate("[FPS, FRAME_COUNT, HIGHLIGHT_FRAME]")
        clip = {"x": 0, "y": 0, "width": WIDTH, "height": HEIGHT}
        for frame in range(count):
            page.evaluate(REPAINT, frame)
            page.screenshot(path=frames / f"frame_{frame:03d}.png", clip=clip)
        browser.close()
    return fps, count, highlight


def run(command: list[str]) -> str:
    # Every argument is a path or a constant of this script.
    result = subprocess.run(command, check=True, capture_output=True, text=True)  # noqa: S603
    return result.stdout


def encode(ffmpeg: str, frames: Path, fps: int, colors: int, gif: Path) -> None:
    pattern = str(frames / "frame_%03d.png")
    palette = str(frames / "palette.png")
    base = [ffmpeg, "-v", "error", "-y", "-framerate", str(fps), "-i", pattern]
    run([*base, "-vf", f"palettegen=max_colors={colors}:stats_mode=full", palette])
    dither = "paletteuse=dither=bayer:bayer_scale=3"
    run([*base, "-i", palette, "-lavfi", dither, "-loop", "0", str(gif)])


def describe(ffprobe: str, gif: Path) -> dict[str, str]:
    entries = "stream=width,height,r_frame_rate,nb_read_frames:format=duration"
    select = ["-count_frames", "-select_streams", "v:0", "-show_entries", entries]
    output = run([ffprobe, "-v", "error", *select, "-of", "json", str(gif)])
    data = json.loads(output)
    return {**data["streams"][0], **data["format"]}


def loops_forever(gif: Path) -> bool:
    """True when the GIF's NETSCAPE2.0 block sets a loop count of 0, which means forever."""
    data = gif.read_bytes()
    at = data.find(b"NETSCAPE2.0")
    return at >= 0 and data[at + 11 : at + 16] == b"\x03\x01\x00\x00\x00"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--colors", type=int, default=128, help="palette size, 64 to 128 (default 128)"
    )
    arguments = parser.parse_args()
    if not 64 <= arguments.colors <= 128:
        parser.error("--colors must be between 64 and 128")
    ffmpeg = program("ffmpeg", "FFMPEG")
    ffprobe = program("ffprobe", "FFPROBE")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    gif = OUTPUT / "architecture.gif"
    png = OUTPUT / "architecture.png"

    with tempfile.TemporaryDirectory() as directory:
        frames = Path(directory)
        fps, count, highlight = capture(frames)
        first = (frames / "frame_000.png").read_bytes()
        last = (frames / f"frame_{count - 1:03d}.png").read_bytes()
        if first != last:
            sys.exit("The last frame differs from the first, so the loop would jump.")
        shutil.copyfile(frames / f"frame_{highlight:03d}.png", png)
        encode(ffmpeg, frames, fps, arguments.colors, gif)

    facts = describe(ffprobe, gif)
    size = gif.stat().st_size
    failures = []
    if (int(facts["width"]), int(facts["height"])) != (WIDTH, HEIGHT):
        failures.append(f"size is {facts['width']}x{facts['height']}")
    if int(facts["nb_read_frames"]) != count:
        failures.append(f"{facts['nb_read_frames']} frames instead of {count}")
    if size >= MAX_BYTES:
        failures.append(f"{size} bytes, over 3 MB")
    if not loops_forever(gif):
        failures.append("the GIF does not loop forever")
    print(
        f"{gif.relative_to(ROOT)}: {facts['width']}x{facts['height']},"
        f" {facts['nb_read_frames']} frames, {float(facts['duration']):.2f} s"
        f" at {facts['r_frame_rate']} fps, {size} bytes, {arguments.colors} colours"
    )
    print(f"{png.relative_to(ROOT)}: frame {highlight}, {png.stat().st_size} bytes")
    if failures:
        sys.exit("Checks failed: " + "; ".join(failures))


if __name__ == "__main__":
    main()
