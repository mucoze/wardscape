"""Release files: the package version, the changelog and the project URLs agree, and the release
workflow publishes only through trusted publishing from pinned actions and only with a real
conduct address."""

import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parents[2]
PROJECT: dict[str, Any] = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
WORKFLOW_TEXT = (ROOT / ".github/workflows/release.yml").read_text()
WORKFLOW: dict[Any, Any] = yaml.safe_load(WORKFLOW_TEXT)
# PyYAML reads the key `on` as the boolean True.
TRIGGERS: dict[str, Any] = WORKFLOW[True]
JOBS: dict[str, Any] = WORKFLOW["jobs"]


def test_changelog_leads_with_the_package_version() -> None:
    headings = re.findall(
        r"^## (\d+\.\d+\.\d+)", (ROOT / "CHANGELOG.md").read_text(), flags=re.MULTILINE
    )
    assert headings[0] == PROJECT["version"]


def test_package_is_marked_alpha_and_names_where_it_lives() -> None:
    assert "Development Status :: 3 - Alpha" in PROJECT["classifiers"]
    urls: dict[str, str] = PROJECT["urls"]
    assert {"Homepage", "Repository", "Issues", "Changelog"} <= urls.keys()
    assert all(url.startswith("https://") for url in urls.values())


def test_license_is_stated_once_as_an_spdx_expression() -> None:
    assert PROJECT["license"] == "Apache-2.0"
    assert not [c for c in PROJECT["classifiers"] if c.startswith("License ::")]


def test_release_runs_only_on_a_version_tag() -> None:
    assert set(TRIGGERS) == {"push"}
    assert "branches" not in TRIGGERS["push"]
    tags: list[str] = TRIGGERS["push"]["tags"]
    assert tags
    assert all(tag.startswith("v[0-9]") for tag in tags)


def test_only_the_publish_job_can_request_an_identity_token() -> None:
    granted = {name: job.get("permissions", {}).get("id-token") for name, job in JOBS.items()}
    assert granted == {"build": None, "publish": "write"}
    assert WORKFLOW["permissions"] == {}


def test_publish_runs_in_a_protected_environment_after_the_build() -> None:
    publish: dict[str, Any] = JOBS["publish"]
    assert publish["needs"] == "build"
    assert publish["environment"]["name"] == "pypi"


def test_release_refers_to_no_secret() -> None:
    assert "secret" not in WORKFLOW_TEXT.lower()


def test_every_action_is_pinned_to_a_commit() -> None:
    uses = [step["uses"] for job in JOBS.values() for step in job["steps"] if "uses" in step]
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


def _conduct_guard() -> str:
    steps: list[dict[str, Any]] = JOBS["build"]["steps"]
    return next(s["run"] for s in steps if "placeholder" in s.get("name", ""))


def _guard_exit_code(folder: Path, text: str) -> int:
    (folder / "CODE_OF_CONDUCT.md").write_text(text)
    return _run_guard(folder)


def _run_guard(folder: Path) -> int:
    return subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", _conduct_guard()],
        cwd=folder,
        check=False,
    ).returncode


def test_build_refuses_the_placeholder_conduct_address(tmp_path: Path) -> None:
    assert _guard_exit_code(tmp_path, "Report to conduct@wardscape.invalid.\n") != 0


def test_build_accepts_the_maintainer_contact_through_github(tmp_path: Path) -> None:
    text = "contacting the maintainer through GitHub, at <https://github.com/mucoze>.\n"
    assert _guard_exit_code(tmp_path, text) == 0


def test_shipped_code_of_conduct_passes_the_build_guard() -> None:
    assert _run_guard(ROOT) == 0
