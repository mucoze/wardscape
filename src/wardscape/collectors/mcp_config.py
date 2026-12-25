"""Read the servers of an MCP configuration file.

Only the name of a server, how it is reached and whether its version is fixed are kept. Commands,
arguments, URLs, headers and environment variables can hold secrets and are never stored.
"""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, cast

from wardscape.collectors.base import CollectionError
from wardscape.model.nodes import McpTransport

CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "claude_desktop_config.json"})

_REMOTE_TYPES = frozenset({"http", "sse", "streamable-http"})
_EXACT_VERSION = re.compile(r"v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]+)?")
_NODE_LAUNCHERS = frozenset({"npx", "bunx"})
_PYTHON_LAUNCHERS = frozenset({"uvx", "pipx"})
_CONTAINER_LAUNCHERS = frozenset({"docker", "podman"})
# Options of `docker run` that take the next argument as their value.
_VALUE_OPTIONS = frozenset(
    {
        "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name",
        "-w", "--workdir", "-u", "--user", "--network", "--entrypoint", "-l", "--label",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Server:
    name: str
    transport: McpTransport | None
    version_pinned: bool | None


def read_servers(document: Any) -> list[Server] | None:
    """The servers of a configuration, or None if it has neither `mcpServers` nor `servers`."""
    if not isinstance(document, dict):
        raise CollectionError("the document is not an object")
    root = cast(dict[str, Any], document)
    entries: Any = None
    for key in ("mcpServers", "servers"):
        if key in root:
            entries = root[key]
            break
    else:
        return None
    if not isinstance(entries, dict):
        raise CollectionError("the list of servers is not an object")
    servers: list[Server] = []
    for name, entry in cast(dict[Any, Any], entries).items():
        if not isinstance(entry, dict):
            raise CollectionError("a server is not an object")
        servers.append(_server(str(name), cast(dict[str, Any], entry)))
    return servers


def _server(name: str, entry: dict[str, Any]) -> Server:
    command, url, kind = entry.get("command"), entry.get("url"), entry.get("type")
    has_command, has_url = isinstance(command, str), isinstance(url, str)
    transport: McpTransport | None = None
    if has_command and not has_url:
        transport = McpTransport.LOCAL_PROCESS
    elif has_url and not has_command:
        transport = McpTransport.REMOTE
    elif isinstance(kind, str) and not (has_command and has_url):
        if kind == "stdio":
            transport = McpTransport.LOCAL_PROCESS
        elif kind in _REMOTE_TYPES:
            transport = McpTransport.REMOTE
    pinned = None
    if transport is McpTransport.LOCAL_PROCESS and isinstance(command, str):
        pinned = launcher_pins_version(command, entry.get("args"))
    return Server(name, transport, pinned)


def launcher_pins_version(command: str, arguments: Any) -> bool | None:
    """Whether a package or image launcher fixes the version. None if it is not one or unclear."""
    if not isinstance(arguments, list):
        return None
    args = [item for item in cast(list[Any], arguments) if isinstance(item, str)]
    if len(args) != len(cast(list[Any], arguments)):
        return None
    launcher = PurePosixPath(command.replace("\\", "/")).name.lower()
    for suffix in (".cmd", ".exe"):
        launcher = launcher.removesuffix(suffix)
    if launcher in _NODE_LAUNCHERS:
        return _package_pinned(_package(args, ("-p", "--package")))
    if launcher in _PYTHON_LAUNCHERS:
        if launcher == "pipx":
            if not args or args[0] != "run":
                return None
            args = args[1:]
        return _package_pinned(_package(args, ("--from",)))
    if launcher in _CONTAINER_LAUNCHERS and args and args[0] == "run":
        return _image_pinned(args[1:])
    return None


def _package(args: list[str], value_options: tuple[str, ...]) -> str | None:
    for index, argument in enumerate(args):
        if argument in value_options:
            return args[index + 1] if index + 1 < len(args) else None
        if not argument.startswith("-"):
            return argument
    return None


def _package_pinned(spec: str | None) -> bool | None:
    if spec is None or spec.startswith((".", "/", "~")) or "://" in spec:
        return None
    if "==" in spec:
        return bool(_EXACT_VERSION.fullmatch(spec.split("==", 1)[1]))
    name, separator, version = spec.rpartition("@")
    if not separator or not name:
        return False
    return bool(_EXACT_VERSION.fullmatch(version))


def _image_pinned(args: list[str]) -> bool | None:
    index = 0
    while index < len(args):
        argument = args[index]
        if argument in _VALUE_OPTIONS:
            index += 2
            continue
        if argument.startswith("-"):
            index += 1
            continue
        if "@sha256:" in argument:
            return True
        tag = argument.rpartition(":")[2] if ":" in argument.rpartition("/")[2] else ""
        if tag in ("", "latest"):
            return False
        return None
    return None
