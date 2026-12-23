"""Load attack test results from disk."""

from pathlib import Path

from pydantic import ValidationError

from wardscape.collectors.base import CollectionError, describe_errors
from wardscape.model.evidence import Evidence


def load_evidence(path: Path) -> Evidence:
    try:
        content = path.read_bytes()
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    try:
        return Evidence.model_validate_json(content)
    except ValidationError as error:
        details = describe_errors(error, "evidence")
        raise CollectionError(f"invalid evidence {path}: {details}") from error
