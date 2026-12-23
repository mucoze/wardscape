"""Load YAML that people write, without features that could hide or inflate content."""

from typing import Any, cast

import yaml

from wardscape.collectors.base import CollectionError


class StrictLoader(yaml.SafeLoader):
    """A safe loader that also rejects duplicate keys and aliases.

    YAML silently keeps the last of two equal keys, which could hide a risky setting from a
    reviewer. Aliases are not needed here and can expand to very large documents.
    """

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            # The type stubs do not describe events.
            mark = cast(Any, self).peek_event().start_mark
            raise yaml.constructor.ConstructorError(None, None, "aliases are not supported", mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key_node, _ in node.value:
            key = str(key_node.value)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, "duplicate key", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def load(content: bytes, loader: type[StrictLoader] = StrictLoader) -> Any:
    """Parse one document. Errors give a line and a reason, never the offending value."""
    try:
        return yaml.load(content, Loader=loader)  # noqa: S506 - based on SafeLoader
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark
        location = f"line {mark.line + 1}: " if mark else ""
        raise CollectionError(f"{location}{error.problem}") from error
    except (yaml.YAMLError, RecursionError, ValueError) as error:
        raise CollectionError("not a valid YAML document") from error
