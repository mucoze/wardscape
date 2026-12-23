"""Rank single changes by how many findings they resolve."""

from collections import defaultdict
from collections.abc import Iterable, Mapping

from pydantic import BaseModel, ConfigDict

from wardscape.model.finding import Finding, Fix
from wardscape.model.nodes import Node


class BreakPoint(BaseModel):
    """A change to one resource or relationship and the findings it resolves."""

    model_config = ConfigDict(frozen=True)

    fix: Fix
    target: str
    resolves: tuple[str, ...]


def rank_break_points(
    findings: Iterable[Finding], nodes: Mapping[str, Node]
) -> tuple[BreakPoint, ...]:
    """Order changes by the number of resolved findings, then by their highest severity.

    The order says nothing about effort, which a snapshot cannot show.
    """
    resolved: defaultdict[Fix, list[Finding]] = defaultdict(list)
    for finding in findings:
        for fix in finding.fixes:
            resolved[fix].append(finding)

    def order(fix: Fix) -> tuple[int, int, str, str, str]:
        items = resolved[fix]
        highest = max(item.severity.rank for item in items)
        return (-len(items), -highest, fix.node_id, fix.source or "", fix.attribute)

    def describe(fix: Fix) -> str:
        name = nodes[fix.node_id].name
        return f"{nodes[fix.source].name} → {name}" if fix.source else name

    return tuple(
        BreakPoint(
            fix=fix,
            target=describe(fix),
            resolves=tuple(item.fingerprint for item in resolved[fix]),
        )
        for fix in sorted(resolved, key=order)
    )
