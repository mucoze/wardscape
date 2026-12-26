"""Commit message format: refuse messages that break the format at commit and push.

Real messages of this repository are kept in tests/unit/commit_messages, named by the commit
they came from. The long bodies of 787ff07 and 3bdb11d and the 100-character line of 513ba4a are
drafts that were split before they were pushed.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_commit_messages.py"
MESSAGES = Path(__file__).parent / "commit_messages"
BOT = "49699333+dependabot[bot]@users.noreply.github.com"
PERSON = "person@example.com"
SCISSORS_LINE = "# " + "-" * 24 + " >8 " + "-" * 24


def run(*args: str, cwd: Path = ROOT, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def check_message(tmp_path: Path, text: str) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text(text, encoding="utf-8")
    return run("--message-file", str(path))


def test_real_message_6c1edd8_passes() -> None:
    result = run("--message-file", str(MESSAGES / "6c1edd8.txt"))
    assert result.returncode == 0
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("787ff07", "body-width: line 1 is 185 characters, limit 72"),
        ("3bdb11d", "body-width: line 1 is 158 characters, limit 72"),
        ("513ba4a", "body-width: line 1 is 100 characters, limit 72"),
    ],
)
def test_real_messages_with_long_body_lines_fail(name: str, rule: str) -> None:
    result = run("--message-file", str(MESSAGES / f"{name}.txt"))
    assert result.returncode == 1
    assert rule in result.stderr


def test_output_never_repeats_message_text(tmp_path: Path) -> None:
    result = check_message(tmp_path, "feat: Secret-value.\nsecret-body-word " + "x" * 80 + "\n")
    assert result.returncode == 1
    assert "ecret" not in result.stderr


@pytest.mark.parametrize(
    ("message", "rule"),
    [
        ("add thing\n\nWhy.\n", "subject-format"),
        ("feature: add thing\n\nWhy.\n", "subject-format: type is not known"),
        ("feat(Checks): add thing\n\nWhy.\n", "subject-format"),
        ("feat: add thing.\n\nWhy.\n", "subject-period"),
        (f"feat: {'x' * 67}\n\nWhy.\n", "subject-length: 73 characters, limit 72"),
        ("feat: add thing\nWhy.\n", "blank-line"),
        ("feat: add thing\n", "body-lines: 0 lines, expected 1 to 2"),
        ("feat: add thing\n\nOne.\nTwo.\nThree.\n", "body-lines: 3 lines, expected 1 to 2"),
        ("feat: add thing\n\nOne.\n\nTwo.\n", "body-paragraphs: 2 paragraphs, limit 1"),
    ],
)
def test_rules_refuse_a_message(tmp_path: Path, message: str, rule: str) -> None:
    result = check_message(tmp_path, message)
    assert result.returncode == 1
    assert rule in result.stderr


@pytest.mark.parametrize(
    "message",
    [
        "feat(checks)!: change thing\n\nWhy.\n",
        "fix(a.b/c-d): change thing\n\nOne.\nTwo.\n",
        "feat: add thing\n\nWhy.\n\nSigned-off-by: A Person <a@example.com>\n",
        'Revert "feat: add thing"\n\nThis reverts commit 6c1edd8.\n',
        "fixup! feat: add thing\n",
        "feat: add thing\n\nWhy.\n# a comment line\n" + SCISSORS_LINE + "\ndiff\n",
    ],
)
def test_rules_accept_a_message(tmp_path: Path, message: str) -> None:
    result = check_message(tmp_path, message)
    assert result.returncode == 0, result.stderr


def test_body_can_be_made_optional(tmp_path: Path) -> None:
    path = tmp_path / "msg"
    path.write_text("fix: tiny\n", encoding="utf-8")
    assert run("--message-file", str(path)).returncode == 1
    assert run("--message-file", str(path), "--body", "optional").returncode == 0


class Repo:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.count = 0
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_AUTHOR_NAME": "Person",
            "GIT_AUTHOR_EMAIL": PERSON,
            "GIT_COMMITTER_NAME": "Person",
            "GIT_COMMITTER_EMAIL": PERSON,
        }

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=self.path,
            env=self.env,
            capture_output=True,
            text=True,
            check=check,
        )

    def commit(self, message: str, *, email: str = PERSON, hooks: bool = False) -> str:
        self.count += 1
        (self.path / f"{self.count}.txt").write_text(message, encoding="utf-8")
        self.git("add", ".")
        self.env["GIT_AUTHOR_EMAIL"] = email
        args = ["commit", "-q", "-m", message]
        if not hooks:
            args = ["-c", "core.hooksPath=/dev/null", *args]
        self.git(*args)
        return self.git("rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    bare = tmp_path / "remote.git"
    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)  # noqa: S603, S607
    result = Repo(work)
    result.git("init", "-q", "-b", "main")
    result.git("remote", "add", "origin", str(bare))
    hooks = work / ".githooks"
    hooks.mkdir()
    (work / "scripts").mkdir()
    for source in (ROOT / ".githooks").iterdir():
        target = hooks / source.name
        target.write_bytes(source.read_bytes())
        target.chmod(0o755)
    (work / "scripts" / SCRIPT.name).write_bytes(SCRIPT.read_bytes())
    result.git("config", "core.hooksPath", ".githooks")
    result.git("config", "init.defaultBranch", "main")
    return result


GOOD = "feat: add thing\n\nWhy it matters."
BAD = "added a thing"


def test_pre_push_refuses_a_commit_made_with_hooks_off_and_passes_after_reword(repo: Repo) -> None:
    repo.commit(GOOD)
    repo.git("push", "-q", "origin", "main")
    repo.commit(BAD)
    refused = repo.git("push", "origin", "main", check=False)
    assert refused.returncode != 0
    assert "subject-format" in refused.stderr
    assert (
        repo.git("ls-remote", "origin", "main").stdout.split()[0]
        != repo.git("rev-parse", "HEAD").stdout.strip()
    )

    repo.git("commit", "-q", "--amend", "-m", GOOD.replace("add", "change"))
    repo.git("push", "-q", "origin", "main")
    assert (
        repo.git("ls-remote", "origin", "main").stdout.split()[0]
        == repo.git("rev-parse", "HEAD").stdout.strip()
    )


def test_commit_msg_hook_refuses_a_bad_message(repo: Repo) -> None:
    (repo.path / "f.txt").write_text("x")
    repo.git("add", "f.txt")
    refused = repo.git("commit", "-q", "-m", BAD, check=False)
    assert refused.returncode != 0
    assert repo.git("rev-parse", "--verify", "HEAD", check=False).returncode != 0


def test_fixup_passes_at_commit_and_fails_at_push(repo: Repo) -> None:
    first = repo.commit(GOOD, hooks=True)
    repo.git("push", "-q", "origin", "main")
    repo.commit(GOOD, hooks=True)
    (repo.path / "extra.txt").write_text("changed")
    repo.git("add", "extra.txt")
    repo.git("commit", "-q", "--fixup", first)
    refused = repo.git("push", "origin", "main", check=False)
    assert refused.returncode != 0
    assert "autosquash-prefix" in refused.stderr


def test_merge_commits_and_deleted_branches_are_skipped(repo: Repo) -> None:
    repo.commit(GOOD)
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-q", "-b", "topic")
    repo.commit(GOOD + " topic")
    repo.git("checkout", "-q", "main")
    repo.commit(GOOD + " main")
    repo.git(
        "-c", "core.hooksPath=/dev/null", "merge", "-q", "--no-ff", "-m", "Merge topic", "topic"
    )
    repo.git("push", "-q", "origin", "main")
    repo.git("push", "-q", "origin", "topic")
    repo.git("push", "-q", "origin", "--delete", "topic")


def test_dependabot_passes_as_the_bot_and_fails_as_a_person(repo: Repo) -> None:
    message = (MESSAGES / "631a5e8.txt").read_text(encoding="utf-8")
    repo.commit(GOOD)
    repo.git("push", "-q", "origin", "main")
    sha = repo.commit(message.rstrip("\n"), email=BOT)
    stdin = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    script = ["--pre-push", "origin"]
    as_bot = run(*script, cwd=repo.path, stdin=stdin)
    assert as_bot.returncode == 0, as_bot.stderr

    repo.env["GIT_AUTHOR_EMAIL"] = PERSON
    repo.git("commit", "-q", "--amend", "--no-verify", "--reset-author", "-m", message.rstrip("\n"))
    sha = repo.git("rev-parse", "HEAD").stdout.strip()
    stdin = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    as_person = run(*script, cwd=repo.path, stdin=stdin)
    assert as_person.returncode == 1
    assert "body-" in as_person.stderr


def test_range_mode_for_ci_handles_an_all_zero_base(repo: Repo) -> None:
    repo.commit(GOOD)
    first = repo.git("rev-parse", "HEAD").stdout.strip()
    bad = repo.commit(BAD)
    assert run("--range", "0" * 40, first, cwd=repo.path).returncode == 0
    assert run("--range", "0" * 40, bad, cwd=repo.path).returncode == 1
    assert run("--range", first, bad, cwd=repo.path).returncode == 1
    assert run("--range", first, first, cwd=repo.path).returncode == 0
