"""Check commit messages against the format in CONTRIBUTING.md.

Standard library only, so hooks and CI run it with `uv run --no-project python`.
Output names the short hash, the rule and the numbers, and never repeats message text.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

TYPES = (
    "build",
    "chore",
    "ci",
    "docs",
    "feat",
    "fix",
    "perf",
    "refactor",
    "revert",
    "style",
    "test",
)
SUBJECT_WIDTH = 72
TYPE_PREFIX = re.compile(rf"^(?:{'|'.join(TYPES)})(?=[(!:])")
SUBJECT = re.compile(rf"^(?:{'|'.join(TYPES)})(?:\([a-z0-9][a-z0-9._/-]*\))?!?: \S")
BOT_SUBJECT = re.compile(rf"^(?:{'|'.join(TYPES)})(?:\([^()\s]+\))?!?: \S")
TRAILER = re.compile(r"^(?:[A-Za-z][A-Za-z0-9-]*|BREAKING CHANGE): \S")
AUTOSQUASH = re.compile(r"^(?:fixup|squash|amend)! ")
GIT_REVERT = re.compile(r'^Revert ".+"$')
SCISSORS = "# ------------------------ >8 ------------------------"
BOT_EMAILS = frozenset({"49699333+dependabot[bot]@users.noreply.github.com"})
ZERO = "0" * 40


def problems(
    message: str,
    *,
    bot: bool = False,
    push: bool = False,
    width: int = 72,
    body_required: bool = True,
) -> list[str]:
    """Return one line per broken rule; `push` makes autosquash subjects fail."""
    lines = message.strip("\n").split("\n")
    subject = lines[0]
    if AUTOSQUASH.match(subject):
        return ["autosquash-prefix: reword before pushing"] if push else []
    if GIT_REVERT.match(subject):
        return []
    found: list[str] = []
    if bot:
        if not BOT_SUBJECT.match(subject):
            found.append("subject-format: not type(scope): summary with a known type")
        return found
    if not SUBJECT.match(subject):
        reason = "type is not known" if not TYPE_PREFIX.match(subject) else "shape is wrong"
        found.append(f"subject-format: {reason}; expected type(scope)!: summary")
    if len(subject) > SUBJECT_WIDTH:
        found.append(f"subject-length: {len(subject)} characters, limit {SUBJECT_WIDTH}")
    if subject.endswith("."):
        found.append("subject-period: subject ends with a period")
    rest = lines[1:]
    if rest and rest[0].strip():
        found.append("blank-line: line 2 is not blank")
    paragraphs = [p.split("\n") for p in "\n".join(rest).strip("\n").split("\n\n") if p.strip()]
    if (
        paragraphs
        and all(TRAILER.match(line) for line in paragraphs[-1])
        and (len(paragraphs) > 1 or not body_required)
    ):
        paragraphs = paragraphs[:-1]
    if len(paragraphs) > 1:
        found.append(f"body-paragraphs: {len(paragraphs)} paragraphs, limit 1")
    body = [line for p in paragraphs for line in p]
    low = 1 if body_required else 0
    if not low <= len(body) <= 2:
        found.append(f"body-lines: {len(body)} lines, expected {low} to 2")
    for number, line in enumerate(body, start=1):
        if len(line) > width:
            found.append(f"body-width: line {number} is {len(line)} characters, limit {width}")
    return found


def clean(text: str) -> str:
    """Drop what git itself drops from an edited message file."""
    text = text.split(SCISSORS, 1)[0]
    return "\n".join(line for line in text.split("\n") if not line.startswith("#")).strip("\n")


def git(*args: str) -> str:
    result = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return result.stdout


def check_commits(shas: list[str], **options: int | bool) -> int:
    failed = 0
    for sha in shas:
        email = git("show", "-s", "--format=%ae", sha).strip()
        message = git("show", "-s", "--format=%B", sha)
        found = problems(message, bot=email in BOT_EMAILS, push=True, **options)  # pyright: ignore[reportArgumentType]
        for line in found:
            print(f"{sha[:7]}: {line}", file=sys.stderr)
        failed += bool(found)
    return failed


def unpushed(tip: str, remote: str) -> list[str]:
    remotes = git("remote").split()
    scope = f"--remotes={remote}" if remote in remotes else "--remotes"
    return git("rev-list", "--no-merges", tip, "--not", scope).split()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", type=int, default=72, help="longest body line")
    parser.add_argument("--body", choices=("required", "optional"), default="required")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--message-file", help="commit-msg hook: the message being written")
    mode.add_argument("--pre-push", metavar="REMOTE", help="pre-push hook: reads refs on stdin")
    mode.add_argument("--range", nargs=2, metavar=("BASE", "HEAD"), help="CI: commits after BASE")
    args = parser.parse_args()
    options = {"width": args.width, "body_required": args.body == "required"}

    if args.message_file:
        merging = (
            subprocess.run(
                ["git", "rev-parse", "-q", "--verify", "MERGE_HEAD"],  # noqa: S607
                capture_output=True,
                check=False,
            ).returncode
            == 0
        )
        if merging:
            return 0
        text = Path(args.message_file).read_text(encoding="utf-8")
        found = problems(clean(text), **options)
        for line in found:
            print(f"commit message: {line}", file=sys.stderr)
        if found:
            print("The message breaks the format in CONTRIBUTING.md.", file=sys.stderr)
        return 1 if found else 0

    if args.range:
        base, head = args.range
        shas = (
            [head]
            if set(base) <= {"0"}
            else git("rev-list", "--no-merges", f"{base}..{head}").split()
        )
        if set(base) <= {"0"} and len(git("show", "-s", "--format=%P", head).split()) > 1:
            shas = []
    else:
        shas = []
        for line in sys.stdin:
            fields = line.split()
            if len(fields) != 4 or fields[1] == ZERO:
                continue
            shas += unpushed(fields[1], args.pre_push)
        shas = list(dict.fromkeys(shas))
    bad = check_commits(shas, **options)
    if bad:
        print(f"{bad} commit(s) break the format in CONTRIBUTING.md.", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
