"""Load JSON from outside, rejecting duplicate keys that could hide a value from a reviewer."""

import json
from typing import Any

from wardscape.collectors.base import CollectionError


def load(content: bytes) -> Any:
    """Parse one document. Errors give a line and a reason, never the offending value."""
    try:
        return json.loads(content, object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as error:
        raise CollectionError(f"line {error.lineno}: {error.msg}") from error
    except (RecursionError, UnicodeDecodeError) as error:
        raise CollectionError("not a valid JSON document") from error


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CollectionError("duplicate key")
        result[key] = value
    return result
