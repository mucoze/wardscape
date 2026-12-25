"""Read a saved `tools/list` answer of an MCP server.

Only the name of each tool and the effect that its annotations claim are kept. Descriptions, titles,
schemas, icons and `_meta` can hold instructions aimed at a model or business content and are
dropped here, before anything else sees them. The specification is docs/specs/mcp-server-tools.md.
"""

from dataclasses import dataclass
from typing import Any, cast

from wardscape.collectors import safe_json
from wardscape.collectors.base import CollectionError
from wardscape.collectors.mcp_annotations import effect_of
from wardscape.model.nodes import ToolEffect
from wardscape.reporting.text import sanitize

MAX_TOOLS = 1000
MAX_NAME = 200


@dataclass(frozen=True)
class ListedTool:
    name: str
    effect: ToolEffect | None


def read_tools(content: bytes) -> list[ListedTool]:
    """The tools of one list, as a JSON-RPC response or the bare result. Raises if it is partial."""
    document = safe_json.load(content)
    if not isinstance(document, dict):
        raise CollectionError("the document is not an object")
    root = cast(dict[str, Any], document)
    if "error" in root:
        raise CollectionError("the answer is an error")
    result: Any = root.get("result", root)
    if not isinstance(result, dict):
        raise CollectionError("the result is not an object")
    body = cast(dict[str, Any], result)
    if body.get("nextCursor"):
        raise CollectionError("the list is one page of several")
    listed = body.get("tools")
    if not isinstance(listed, list):
        raise CollectionError("no tools list")
    entries = cast(list[Any], listed)
    if len(entries) > MAX_TOOLS:
        raise CollectionError(f"more than {MAX_TOOLS} tools")
    tools: list[ListedTool] = []
    for entry in entries:
        name = cast(dict[str, Any], entry).get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name.strip():
            raise CollectionError("a tool has no name")
        annotations = cast(dict[str, Any], entry).get("annotations")
        tools.append(ListedTool(sanitize(name.strip())[:MAX_NAME], effect_of(annotations)))
    return tools
