"""Load a recorded snapshot from disk."""

from pathlib import Path

from pydantic import ValidationError

from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.model.snapshot import Snapshot


class FixtureCollector:
    def __init__(self, path: Path) -> None:
        self._path = path

    def collect(self) -> Snapshot:
        try:
            content = self._path.read_bytes()
        except OSError as error:
            raise CollectionError(f"cannot read {self._path}: {error.strerror}") from error
        try:
            return Snapshot.model_validate_json(content)
        except ValidationError as error:
            details = describe_errors(error, "snapshot")
            raise CollectionError(f"invalid snapshot {self._path}: {details}") from error
