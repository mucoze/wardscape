"""Interface shared by every snapshot source."""

from typing import Protocol

from pydantic import ValidationError

from wardscape.model.snapshot import Snapshot


class CollectionError(Exception):
    """A snapshot could not be produced. The message is safe to show to users."""


class Collector(Protocol):
    def collect(self) -> Snapshot: ...


def describe_errors(error: ValidationError, root: str) -> str:
    """Report locations and reasons, not the offending values: snapshots are sensitive."""
    return "; ".join(
        f"{'.'.join([root, *map(str, item['loc'])])}: {item['msg']}"
        for item in error.errors(include_input=False, include_url=False)
    )
