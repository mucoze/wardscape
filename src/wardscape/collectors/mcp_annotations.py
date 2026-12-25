"""What the annotations of an MCP tool claim about its effect."""

from typing import Any, cast

from wardscape.model.nodes import ToolEffect


def effect_of(annotations: object) -> ToolEffect | None:
    """The effect that MCP annotation hints claim, with the defaults of the MCP specification.

    `destructiveHint` defaults to true, so annotations that state neither hint mean irreversible.
    No annotations, or an empty object, say nothing and leave the effect unknown.
    """
    if not isinstance(annotations, dict) or not annotations:
        return None
    hints = cast(dict[str, Any], annotations)
    if hints.get("readOnlyHint") is True:
        return ToolEffect.READ
    if hints.get("destructiveHint") is False:
        return ToolEffect.WRITE
    return ToolEffect.IRREVERSIBLE
