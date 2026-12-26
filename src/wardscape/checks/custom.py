"""Judge nodes with a custom rule. Three-valued: a missing attribute never gives a pass."""

from collections.abc import Iterator
from enum import Enum
from typing import get_args

from wardscape.checks.base import Evaluate, Outcome, Rule, RuleMetadata
from wardscape.graph.builder import SecurityGraph
from wardscape.model.custom_rules import Condition, CustomRule
from wardscape.model.finding import Severity, Status
from wardscape.model.nodes import Node, NodeBase

# True, False, or None for "not known". `missing` collects the attributes behind a None.


def _value(node: NodeBase, attribute: str) -> object:
    value = getattr(node, attribute, None)
    return value.value if isinstance(value, Enum) else value


def _holds(condition: Condition, node: NodeBase, missing: set[str]) -> bool | None:
    if condition.attribute is not None:
        actual = _value(node, condition.attribute)
        if actual is None:
            missing.add(condition.attribute)
            return None
        if condition.is_ is not None:
            return actual == condition.is_
        if condition.is_not is not None:
            return actual != condition.is_not
        if condition.in_ is not None:
            return actual in condition.in_
        return actual not in (condition.not_in or ())
    if condition.not_ is not None:
        inner = _holds(condition.not_, node, missing)
        return None if inner is None else not inner
    if condition.all_ is not None:
        results = [_holds(item, node, missing) for item in condition.all_]
        if False in results:
            return False
        return None if None in results else True
    results = [_holds(item, node, missing) for item in condition.any_ or ()]
    if True in results:
        return True
    return None if None in results else False


def node_types() -> dict[str, type[NodeBase]]:
    """Node classes by their ``kind``, from the snapshot's own union of nodes."""
    return {item.model_fields["kind"].default: item for item in get_args(get_args(Node)[0])}


def make_rule(spec: CustomRule) -> Rule:
    node_type = node_types()[spec.applies_to]

    def evaluate(graph: SecurityGraph) -> Iterator[Outcome]:
        for node in graph.nodes_of(node_type):
            missing: set[str] = set()
            selected = True if spec.filter is None else _holds(spec.filter, node, missing)
            if selected is False:
                continue
            failing = _holds(spec.fail_when, node, missing)
            # Kleene AND of the filter and the failure: an undecidable filter leaves the node
            # unknown unless the failure condition is false anyway.
            if selected is None and failing is not False:
                failing = None
            if failing is None:
                names = ", ".join(sorted(missing))
                yield Outcome(
                    Status.UNKNOWN,
                    node.id,
                    f"It is not known whether '{node.name}' fails '{spec.title}': {names} "
                    "is not set.",
                )
            elif failing:
                message = (
                    spec.message.format(name=node.name, id=node.id)
                    if spec.message
                    else f"'{node.name}' fails: {spec.title}"
                )
                yield Outcome(Status.FAIL, node.id, message)
            else:
                yield Outcome(Status.PASS, node.id, f"'{node.name}' meets '{spec.title}'.")

    metadata = RuleMetadata(
        id=spec.id,
        title=spec.title,
        severity=Severity(spec.severity),
        description=spec.description,
        remediation=spec.remediation,
    )
    evaluator: Evaluate = evaluate
    return Rule(metadata, evaluator, (), "custom")
