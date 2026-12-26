"""Read and write the history file of ``scan --history``."""

import os
import tempfile
from pathlib import Path
from typing import Any, cast

from pydantic import ValidationError

from wardscape.collectors import safe_json
from wardscape.collectors.base import CollectionError
from wardscape.model.history import HISTORY_VERSION, MAX_BYTES, HistoryFile


def read_history(path: Path) -> HistoryFile | None:
    """Return the history, or None when the file does not exist yet.

    Errors give a location and a reason, never a value from the file.
    """
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise CollectionError(f"cannot read {path}: {error.strerror}") from error
    if len(content) > MAX_BYTES:
        raise CollectionError(f"invalid history {path}: the file is larger than 50 MB")
    try:
        document: Any = safe_json.load(content)
    except CollectionError as error:
        raise CollectionError(f"invalid history {path}: {error}") from error
    top = cast("dict[str, Any]", document) if isinstance(document, dict) else {}
    version = top.get("history_version")
    if isinstance(version, int) and not isinstance(version, bool) and version > HISTORY_VERSION:
        raise CollectionError(
            f"invalid history {path}: history_version is newer than this release reads"
        )
    try:
        parsed = HistoryFile.model_validate(document)
    except ValidationError as error:
        raise CollectionError(f"invalid history {path}: {_describe(error)}") from error
    seen: set[str] = set()
    for position, entry in enumerate(parsed.findings):
        if entry.fingerprint in seen:
            raise CollectionError(
                f"invalid history {path}: findings.{position}.fingerprint: appears twice"
            )
        seen.add(entry.fingerprint)
    return parsed


def write_history(path: Path, history: HistoryFile) -> None:
    """Write to a temporary file beside ``path`` and rename it, so a failure keeps the old file."""
    content = history.model_dump_json(indent=2, ensure_ascii=True) + "\n"
    temporary: str | None = None
    try:
        handle, temporary = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
        Path(temporary).replace(path)
    except OSError as error:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
        raise CollectionError(f"cannot write {path}: {error.strerror}") from error


def _describe(error: ValidationError) -> str:
    """Name locations and reasons only. An unknown key is itself input, so it is not repeated."""
    parts: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        location = list(item["loc"])
        if item["type"] == "extra_forbidden":
            parts.append(f"{'.'.join(map(str, [*location[:-1], '(a key)']))}: not permitted here")
        else:
            parts.append(f"{'.'.join(map(str, location))}: {item['msg']}")
    more = f" (and {len(parts) - 10} more)" if len(parts) > 10 else ""
    return "; ".join(parts[:10]) + more
