"""Load the file that lists accepted risks."""

from pathlib import Path

from pydantic import ValidationError

from wardscape.collectors.base import CollectionError
from wardscape.collectors.safe_yaml import load
from wardscape.model.acceptance import MAX_ENTRIES, Acceptance, AcceptanceFile

MAX_BYTES = 1_000_000


def load_acceptances(path: Path) -> tuple[Acceptance, ...]:
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    if len(content) > MAX_BYTES:
        raise CollectionError(f"invalid accepted risks {path}: the file is larger than 1 MB")
    try:
        parsed = AcceptanceFile.model_validate(load(content))
    except CollectionError as error:
        raise CollectionError(f"invalid accepted risks {path}: {error}") from error
    except ValidationError as error:
        raise CollectionError(f"invalid accepted risks {path}: {_describe(error)}") from error
    if len(parsed.accepted) > MAX_ENTRIES:
        raise CollectionError(f"invalid accepted risks {path}: more than {MAX_ENTRIES} entries")
    seen: set[str] = set()
    for position, entry in enumerate(parsed.accepted):
        if entry.fingerprint in seen:
            raise CollectionError(
                f"invalid accepted risks {path}: accepted.{position}.fingerprint: appears twice"
            )
        seen.add(entry.fingerprint)
    return parsed.accepted


def _describe(error: ValidationError) -> str:
    """Name locations and reasons only. An unknown key is itself input, so it is not repeated."""
    parts: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        location = list(item["loc"])
        if item["type"] == "extra_forbidden":
            parts.append(f"{'.'.join(map(str, [*location[:-1], '(a key)']))}: not permitted here")
        else:
            parts.append(f"{'.'.join(map(str, location))}: {item['msg']}")
    return "; ".join(parts)
