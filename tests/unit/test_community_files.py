"""Community files: issue form required fields, relative links in the Markdown files that GitHub
renders from the repository, and the conduct contact."""

import re
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
FORMS = [
    f for f in sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml")) if f.name != "config.yml"
]
MARKDOWN = [
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "GOVERNANCE.md",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/guide/azure.md",
    "docs/guide/aws.md",
    "docs/guide/ci.md",
    "docs/guide/cloudformation.md",
    "docs/guide/manifest.md",
    "docs/guide/project-files.md",
    "docs/guide/role-access.md",
    "docs/guide/vertex.md",
    "examples/fleet-finance/README.md",
]
# Top-level fields GitHub requires in an issue form, and its body element types.
FORM_KEYS = {"name", "description", "body"}
INPUT_TYPES = {"markdown", "textarea", "input", "dropdown", "checkboxes", "upload"}


def test_there_are_issue_forms() -> None:
    assert len(FORMS) >= 3


@pytest.mark.parametrize("form", FORMS, ids=lambda p: p.name)
def test_issue_form_has_what_github_requires(form: Path) -> None:
    data = yaml.safe_load(form.read_text())
    assert data.keys() >= FORM_KEYS
    ids = [item["id"] for item in data["body"] if "id" in item]
    assert len(ids) == len(set(ids))
    for item in data["body"]:
        assert item["type"] in INPUT_TYPES
        if item["type"] != "markdown":
            assert item["attributes"]["label"]
        if item["type"] == "dropdown":
            assert item["attributes"]["options"]


def test_issue_config_turns_off_blank_issues() -> None:
    data = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml").read_text())
    assert data == {"blank_issues_enabled": False}


@pytest.mark.parametrize("name", MARKDOWN)
def test_relative_links_resolve(name: str) -> None:
    path = ROOT / name
    text = path.read_text()
    targets = re.findall(r"\]\(([^)\s]+)\)", text)
    relative = [t.split("#")[0] for t in targets if not re.match(r"[a-z]+:", t)]
    for target in filter(None, relative):
        assert (path.parent / target).exists(), f"{name} links to missing {target}"


def test_conduct_contact_is_the_maintainer_profile_on_github() -> None:
    text = (ROOT / "CODE_OF_CONDUCT.md").read_text()
    repository = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["urls"][
        "Repository"
    ]
    owner = repository.removeprefix("https://github.com/").split("/")[0]
    contact = re.search(r"by contacting the\s+maintainer through GitHub, at <(\S+?)>\.", text)
    assert contact is not None
    assert contact.group(1) == f"https://github.com/{owner}"
    assert "wardscape.invalid" not in text
    assert "[INSERT CONTACT METHOD]" not in text
    assert "CC BY 4.0" in text
