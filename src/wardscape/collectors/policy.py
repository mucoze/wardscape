"""Load the organization policy file and the rule files that it lists."""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pydantic import ValidationError

from wardscape.checks.base import Rule
from wardscape.checks.registry import load_rules
from wardscape.collectors.base import CollectionError
from wardscape.collectors.custom_rules import describe, load_custom_rules
from wardscape.collectors.safe_yaml import load
from wardscape.model.policy import Policy

MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    rules: tuple[Rule, ...]


def load_policy(path: Path, extra_rule_files: tuple[Path, ...] = ()) -> LoadedPolicy:
    """Read the policy. Rule ids that it names must exist, so a rename cannot drop a requirement."""
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    if len(content) > MAX_BYTES:
        raise CollectionError(f"invalid policy {path}: the file is larger than 1 MB")
    try:
        policy = Policy.model_validate(load(content))
    except CollectionError as error:
        raise CollectionError(f"invalid policy {path}: {error}") from error
    except ValidationError as error:
        raise CollectionError(f"invalid policy {path}: {describe(error)}") from error
    listed: list[Path] = []
    for position, name in enumerate(policy.rules):
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise CollectionError(
                f"invalid policy {path}: rules.{position}: a path must stay inside the "
                "folder of the policy"
            )
        listed.append(path.parent / name)
    rules = load_custom_rules((*listed, *extra_rule_files))
    known = {rule.metadata.id for rule in (*load_rules(), *rules)}
    for where, keys in (
        ("severity_floor", policy.severity_floor),
        ("never_accept", policy.never_accept),
    ):
        if any(key not in known for key in keys):
            raise CollectionError(f"invalid policy {path}: {where}: a rule id is not known")
    return LoadedPolicy(policy, rules)
