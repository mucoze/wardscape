"""Read Amazon Bedrock agents from several AWS accounts into one snapshot.

Each account is read by the single-account collector with its own profile. The snapshots are
merged after the account name is put into every id, so that two accounts that name a role or an
agent alike never merge into one resource.
"""

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from wardscape.collectors.base import CollectionError
from wardscape.collectors.bedrock_account import (
    MAX_RESOURCES,
    BedrockAccountCollector,
    Clients,
    _Budget,  # pyright: ignore[reportPrivateUsage]
)
from wardscape.model.snapshot import CollectionGap, Snapshot

# The name becomes part of ids and gap scopes, so only this shape is accepted.
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


def qualify(identifier: str, account: str) -> str:
    """Put the account after the kind of an id or gap scope: `agent/eu-1/X` -> `agent/a/eu-1/X`.

    The kind stays first because later steps read it from the start of an id. A scope without a
    kind, such as `region.limit`, is about the whole run and is returned as it is.
    """
    kind, separator, rest = identifier.partition("/")
    return f"{kind}/{account}/{rest}" if separator else identifier


class BedrockAccountsCollector:
    def __init__(
        self,
        profiles: Sequence[str],
        regions: Sequence[str],
        clients: Mapping[str, Mapping[str, Clients]] | None = None,
        collected_at: datetime | None = None,
        max_resources: int = MAX_RESOURCES,
    ) -> None:
        # Sorted and without repeats, so that the same accounts always give the same snapshot.
        self._profiles = tuple(sorted(set(profiles)))
        if not self._profiles or not all(ACCOUNT_NAME.fullmatch(name) for name in self._profiles):
            raise CollectionError("a profile name must be letters, digits, '_' and '-'")
        self._regions = regions
        self._clients = clients or {}
        self._collected_at = collected_at or datetime.now(UTC)
        self._max_resources = max_resources

    def collect(self) -> Snapshot:
        # One budget for the run, so that the cut does not depend on how many accounts there are.
        budget = _Budget(self._max_resources)
        snapshots: dict[str, Snapshot] = {}
        gaps: list[CollectionGap] = []
        first_failure: CollectionError | None = None
        for profile in self._profiles:
            try:
                snapshots[profile] = BedrockAccountCollector(
                    self._regions,
                    profile,
                    clients=self._clients.get(profile),
                    collected_at=self._collected_at,
                    budget=budget,
                ).collect()
            except CollectionError as error:
                # An account that cannot be read must not look like an account without agents.
                first_failure = first_failure or error
                gaps.append(CollectionGap(scope=f"account.{profile}", reason=str(error)))
        if first_failure and not snapshots:
            raise first_failure
        nodes = [
            node.model_copy(update={"id": qualify(node.id, profile)})
            for profile, snapshot in snapshots.items()
            for node in snapshot.nodes
        ]
        edges = [
            edge.model_copy(
                update={
                    "source": qualify(edge.source, profile),
                    "target": qualify(edge.target, profile),
                }
            )
            for profile, snapshot in snapshots.items()
            for edge in snapshot.edges
        ]
        for profile, snapshot in snapshots.items():
            gaps.extend(
                CollectionGap(scope=qualify(gap.scope, profile), reason=gap.reason)
                for gap in snapshot.gaps
            )
        regions = ",".join(sorted(set(self._regions)))
        return Snapshot(
            schema_version="0.8",
            collected_at=self._collected_at,
            source=f"bedrock:{regions}@{','.join(snapshots)}",
            nodes=tuple(sorted(nodes, key=lambda node: node.id)),
            edges=tuple(sorted(edges, key=lambda e: (e.source, e.target, e.kind))),
            gaps=tuple({gap.scope: gap for gap in sorted(gaps, key=lambda g: g.scope)}.values()),
        )
