"""Load files of custom rules (docs/specs/policy-and-custom-rules.md, ADR 0015)."""

from pathlib import Path
from string import Formatter
from typing import Any, get_args

from pydantic import TypeAdapter, ValidationError

from wardscape.checks.base import Rule
from wardscape.checks.custom import make_rule, node_types
from wardscape.checks.registry import load_rules
from wardscape.collectors.base import CollectionError
from wardscape.collectors.safe_yaml import load
from wardscape.model.custom_rules import (
    MAX_DEPTH,
    MAX_RULES,
    MAX_TESTS,
    Condition,
    CustomRule,
    CustomRuleFile,
)

MAX_BYTES = 1_000_000
_PLACEHOLDERS = {"name", "id"}


def load_custom_rules(paths: tuple[Path, ...]) -> tuple[Rule, ...]:
    built_in = {rule.metadata.id for rule in load_rules()}
    seen: set[str] = set()
    rules: list[Rule] = []
    for path in paths:
        for spec in _read(path):
            if spec.id in built_in or spec.id in seen:
                raise CollectionError(f"invalid rules {path}: the id {spec.id} is already used")
            seen.add(spec.id)
            rules.append(make_rule(spec))
    if len(rules) > MAX_RULES:
        raise CollectionError(f"invalid rules: more than {MAX_RULES} rules in all")
    return tuple(rules)


def _read(path: Path) -> tuple[CustomRule, ...]:
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    if len(content) > MAX_BYTES:
        raise CollectionError(f"invalid rules {path}: the file is larger than 1 MB")
    try:
        parsed = CustomRuleFile.model_validate(load(content))
    except CollectionError as error:
        raise CollectionError(f"invalid rules {path}: {error}") from error
    except ValidationError as error:
        raise CollectionError(f"invalid rules {path}: {describe(error)}") from error
    for position, rule in enumerate(parsed.rules):
        problem = _problem(rule)
        if problem:
            raise CollectionError(f"invalid rules {path}: rules.{position}: {problem}")
    return parsed.rules


def _problem(rule: CustomRule) -> str | None:
    fields = node_types()[rule.applies_to].model_fields
    for name, condition in (("filter", rule.filter), ("fail_when", rule.fail_when)):
        if condition is None:
            continue
        if _depth(condition) > MAX_DEPTH:
            return f"{name}: more than {MAX_DEPTH} levels"
        if _tests(condition) > MAX_TESTS:
            return f"{name}: more than {MAX_TESTS} tests"
        found = _check_tests(condition, fields)
        if found:
            return f"{name}: {found}"
    if rule.message is not None:
        try:
            parts = list(Formatter().parse(rule.message))
        except ValueError:
            return "message: unbalanced braces"
        for _, field, spec, conversion in parts:
            if field is not None and (field not in _PLACEHOLDERS or spec or conversion):
                return "message: only {name} and {id} may be filled in"
    return None


def _depth(condition: Condition) -> int:
    children = [*(condition.all_ or ()), *(condition.any_ or ())]
    if condition.not_ is not None:
        children.append(condition.not_)
    return 1 + max((_depth(child) for child in children), default=0)


def _tests(condition: Condition) -> int:
    if condition.attribute is not None:
        return 1
    children = [*(condition.all_ or ()), *(condition.any_ or ())]
    if condition.not_ is not None:
        children.append(condition.not_)
    return sum(_tests(child) for child in children)


def _check_tests(condition: Condition, fields: dict[str, Any]) -> str | None:
    if condition.attribute is not None:
        field = fields.get(condition.attribute)
        if field is None or condition.attribute == "kind":
            return "an attribute is not known for this kind of node"
        values = [
            value
            for value in (
                condition.is_,
                condition.is_not,
                *(condition.in_ or ()),
                *(condition.not_in or ()),
            )
            if value is not None
        ]
        wants_bool = bool in get_args(field.annotation)
        adapter = TypeAdapter(field.annotation)
        for value in values:
            if isinstance(value, bool) != wants_bool:
                return "a value has the wrong type for its attribute"
            try:
                adapter.validate_python(value)
            except ValidationError:
                return "a value is not one that the attribute can have"
        return None
    children = [*(condition.all_ or ()), *(condition.any_ or ())]
    if condition.not_ is not None:
        children.append(condition.not_)
    for child in children:
        found = _check_tests(child, fields)
        if found:
            return found
    return None


def describe(error: ValidationError) -> str:
    """Name locations and reasons only. An unknown key is itself input, so it is not repeated."""
    parts: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        location = list(item["loc"])
        if location[:1] == ["severity_floor"]:
            # Below this key the location is a rule id that the file wrote.
            parts.append("severity_floor: an entry is not a rule id with a severity")
            continue
        if item["type"] == "extra_forbidden":
            parts.append(f"{'.'.join(map(str, [*location[:-1], '(a key)']))}: not permitted here")
        else:
            parts.append(f"{'.'.join(map(str, location))}: {item['msg']}")
    return "; ".join(parts)
