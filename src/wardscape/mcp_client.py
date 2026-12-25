"""Ask one local MCP server for its tool list over stdio, with the standard library only.

This is the only module that starts a program, and only the `mcp-tools` command calls it. It sends
`server/discover`, `initialize`, `notifications/initialized` and `tools/list`, never `tools/call`.
What it keeps is the name of each tool and the values of `readOnlyHint` and `destructiveHint`; the
rest of the answer is dropped here. The specification is docs/specs/mcp-server-tools.md and the
decision is docs/adr/0014-listing-tools-by-starting-a-server.md.
"""

import contextlib
import json
import os
import select
import signal
import subprocess
import time
from typing import Any, cast

from wardscape.collectors.base import CollectionError
from wardscape.collectors.mcp_tools import MAX_NAME, MAX_TOOLS
from wardscape.reporting.text import sanitize

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
TOTAL_SECONDS = 30.0
PROBE_SECONDS = 5.0
MAX_LINE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 16_000_000
MAX_PAGES = 20
STOP_GRACE_SECONDS = 1.0
CLIENT_INFO = {"name": "wardscape", "version": "0"}
_META_VERSION = "io.modelcontextprotocol/protocolVersion"
_METHOD_NOT_FOUND = -32601


class _Silent(Exception):
    """The server gave no answer in time, closed its output or exited."""


class _Failed(Exception):
    """The server answered with a JSON-RPC error."""

    def __init__(self, error: dict[str, Any]) -> None:
        super().__init__("error answer")
        self.error = error


class _Session:
    """One running server, in a process group of its own so that the whole group can be stopped."""

    def __init__(self, command: list[str], deadline: float) -> None:
        self._deadline = deadline
        self._buffer = bytearray()
        self._received = 0
        self._next_id = 0
        try:
            self._process = subprocess.Popen(  # noqa: S603 - the person's own command, no shell
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except (OSError, ValueError) as error:
            raise CollectionError("the server could not be started") from error
        self._stdin = cast(Any, self._process.stdin).fileno()
        self._stdout = cast(Any, self._process.stdout).fileno()
        os.set_blocking(self._stdin, False)

    def stop(self) -> None:
        group = self._process.pid
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._process.wait(timeout=STOP_GRACE_SECONDS)
        # Grandchildren that ignored SIGTERM, or outlived the server, are still in the group.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGKILL)
        self._process.wait()
        for stream in (self._process.stdin, self._process.stdout):
            if stream is not None:
                stream.close()

    def send(self, message: dict[str, Any]) -> None:
        data = (json.dumps(message) + "\n").encode()
        try:
            while data:
                # A server that never reads its input must not outlast the deadline.
                remaining = self._deadline - time.monotonic()
                if remaining <= 0 or not select.select([], [self._stdin], [], remaining)[1]:
                    raise _Silent
                try:
                    data = data[os.write(self._stdin, data) :]
                except BlockingIOError:
                    continue
        except OSError as error:
            raise _Silent from error

    def notify(self, method: str) -> None:
        self.send({"jsonrpc": "2.0", "method": method})

    def request(
        self, method: str, params: dict[str, Any], wait: float | None = None
    ) -> dict[str, Any]:
        """The result of one request. Requests from the server are answered with an error."""
        self._next_id += 1
        identifier = self._next_id
        self.send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        limit = self._deadline
        if wait is not None:
            limit = min(limit, time.monotonic() + wait)
        while True:
            message = self._read(limit)
            if "method" in message:
                self._answer_request(message)
            elif message.get("id") == identifier:
                error = message.get("error")
                if error is not None:
                    raise _Failed(cast(dict[str, Any], error) if isinstance(error, dict) else {})
                result = message.get("result")
                if not isinstance(result, dict):
                    raise _Failed({})
                return cast(dict[str, Any], result)

    def _answer_request(self, message: dict[str, Any]) -> None:
        if "id" not in message:
            return
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
        if message.get("method") == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": _METHOD_NOT_FOUND, "message": "not supported"}
        self.send(reply)

    def _read(self, limit: float) -> dict[str, Any]:
        """The next JSON object that the server sent, skipping lines that are not one."""
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline])
                del self._buffer[: newline + 1]
                try:
                    message = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(message, dict):
                    return cast(dict[str, Any], message)
                continue
            if len(self._buffer) > MAX_LINE_BYTES:
                raise CollectionError(f"the server sent a line longer than {MAX_LINE_BYTES} bytes")
            remaining = limit - time.monotonic()
            if remaining <= 0 or not select.select([self._stdout], [], [], remaining)[0]:
                raise _Silent
            chunk = os.read(self._stdout, 65536)
            if not chunk:
                raise _Silent
            self._received += len(chunk)
            if self._received > MAX_TOTAL_BYTES:
                raise CollectionError(f"the server sent more than {MAX_TOTAL_BYTES} bytes")
            self._buffer.extend(chunk)


def list_tools(command: list[str]) -> list[dict[str, Any]]:
    """The tools of the server that `command` starts, each as `name` and the two kept hints.

    Raises `CollectionError` with a fixed message when the server cannot be asked. Nothing the
    server said is repeated in a message.
    """
    if os.name != "posix":
        raise CollectionError("this command needs Linux or macOS")
    deadline = time.monotonic() + TOTAL_SECONDS
    # The server has a session of its own, so a signal to wardscape never reaches it; turn the ones
    # that end the process into an exception so that the group is still stopped.
    previous = _catch_termination()
    try:
        session = _Session(command, deadline)
        try:
            try:
                version = _discover(session)
                meta: dict[str, Any] | None = _meta(version)
            except (_Silent, _Failed):
                session.stop()
                session = _Session(command, deadline)
                _initialize(session)
                meta = None
            return _collect_tools(session, meta)
        except _Silent as error:
            raise CollectionError(
                "the server did not answer in time or closed its output"
            ) from error
        except _Failed as error:
            raise CollectionError("the server answered with an error") from error
        finally:
            session.stop()
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def _catch_termination() -> dict[int, Any]:
    def interrupt(number: int, frame: object) -> None:
        raise KeyboardInterrupt

    try:
        return {
            number: signal.signal(number, interrupt) for number in (signal.SIGTERM, signal.SIGHUP)
        }
    except ValueError:  # not the main thread
        return {}


def _meta(version: str) -> dict[str, Any]:
    return {
        _META_VERSION: version,
        "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def _discover(session: _Session) -> str:
    """The version for `tools/list`. Raises `_Failed` or `_Silent` when the server is not modern."""
    version = MODERN_VERSION
    for _ in range(2):
        try:
            result = session.request("server/discover", {"_meta": _meta(version)}, PROBE_SECONDS)
        except _Failed as error:
            # An error that lists versions is the unsupported-version error; any other error means
            # the server does not know `server/discover`.
            version = _pick(_listed_versions(error.error.get("data")))
            continue
        listed = _listed_versions(result)
        if listed and version not in listed:
            version = _pick(listed)
            continue
        return version
    raise _Failed({})


def _listed_versions(container: object) -> list[str]:
    if not isinstance(container, dict):
        return []
    values = cast(dict[str, Any], container)
    for key in ("supportedVersions", "supported", "protocolVersions"):
        found = values.get(key)
        if isinstance(found, list):
            return [item for item in cast(list[Any], found) if isinstance(item, str)]
    return []


def _pick(listed: list[str]) -> str:
    """The newest listed version that is not older than the first one with `server/discover`."""
    modern = sorted(item for item in listed if item >= MODERN_VERSION)
    if not modern:
        raise _Failed({})
    return modern[-1]


def _initialize(session: _Session) -> None:
    session.request(
        "initialize",
        {"protocolVersion": LEGACY_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
    )
    session.notify("notifications/initialized")


def _collect_tools(session: _Session, meta: dict[str, Any] | None) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(MAX_PAGES):
        params: dict[str, Any] = {}
        if cursor is not None:
            params["cursor"] = cursor
        if meta is not None:
            params["_meta"] = meta
        result = session.request("tools/list", params)
        listed = result.get("tools")
        if not isinstance(listed, list):
            raise CollectionError("the server's answer has no tools list")
        for entry in cast(list[Any], listed):
            tools.append(_keep(entry))
            if len(tools) > MAX_TOOLS:
                raise CollectionError(f"the server lists more than {MAX_TOOLS} tools")
        following = result.get("nextCursor")
        if not following:
            return tools
        if not isinstance(following, str) or following in seen:
            raise CollectionError("the server's page cursors do not end")
        seen.add(following)
        cursor = following
    raise CollectionError(f"the server's list has more than {MAX_PAGES} pages")


def _keep(entry: object) -> dict[str, Any]:
    name = cast(dict[str, Any], entry).get("name") if isinstance(entry, dict) else None
    if not isinstance(name, str) or not name.strip():
        raise CollectionError("a tool has no name")
    kept: dict[str, Any] = {"name": sanitize(name.strip())[:MAX_NAME]}
    annotations = cast(dict[str, Any], entry).get("annotations")
    if isinstance(annotations, dict):
        hints = {
            key: value
            for key, value in cast(dict[str, Any], annotations).items()
            if key in ("readOnlyHint", "destructiveHint") and isinstance(value, bool)
        }
        if hints:
            kept["annotations"] = hints
        elif annotations:
            # Other hints only: MCP defaults destructiveHint to true, as effect_of reads them.
            kept["annotations"] = {"destructiveHint": True}
    return kept
