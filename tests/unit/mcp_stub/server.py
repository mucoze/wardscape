# pyright: basic
"""A small local MCP server over stdio for tests/unit/test_mcp_client.py.

argv[1] is the behaviour. Every method it receives is appended to the file in WARD_STUB_LOG.
Its tools carry a canary in each field that wardscape must drop.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

MODE = sys.argv[1]
LOG = os.environ.get("WARD_STUB_LOG")
CANARY = "CANARY-5e2c"
TOOLS = [
    {
        "name": "get_ticket",
        "description": CANARY,
        "title": CANARY,
        "inputSchema": {"type": "object", "properties": {CANARY: {}}},
        "annotations": {"readOnlyHint": True, "openWorldHint": True, "title": CANARY},
        "_meta": {"note": CANARY},
    },
    {"name": "update_ticket", "annotations": {"readOnlyHint": False, "destructiveHint": False}},
    {"name": "delete_ticket"},
    {"name": "send_ticket", "annotations": {"openWorldHint": True}},
]


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def record(message: dict) -> None:
    if LOG:
        with Path(LOG).open("a") as handle:
            handle.write(
                json.dumps(
                    {
                        "method": message.get("method"),
                        "params": message.get("params"),
                        "id": message.get("id"),
                        "result": "result" in message,
                        "error": "error" in message,
                    }
                )
                + "\n"
            )


def reply(message: dict, result: dict) -> None:
    send({"jsonrpc": "2.0", "id": message["id"], "result": result})


def fail(message: dict, code: int, data: dict | None = None) -> None:
    error: dict = {"code": code, "message": CANARY}
    if data is not None:
        error["data"] = data
    send({"jsonrpc": "2.0", "id": message["id"], "error": error})


def page(message: dict) -> dict:
    if MODE == "endless":
        cursor = message.get("params", {}).get("cursor", "0")
        return {"tools": [{"name": f"tool-{cursor}"}], "nextCursor": f"{int(cursor) + 1}"}
    if MODE == "paged":
        cursor = int(message.get("params", {}).get("cursor", "0"))
        result: dict = {"tools": TOOLS[cursor : cursor + 1]}
        if cursor + 1 < len(TOOLS):
            result["nextCursor"] = str(cursor + 1)
        return result
    return {"tools": TOOLS}


if MODE == "exits":
    sys.exit(3)
if MODE == "flood":
    sys.stdout.write("x" * 5_000_000)
    sys.stdout.flush()
    time.sleep(60)
if MODE == "flood-lines":
    while True:
        sys.stdout.write("{}\n" * 10000)
        sys.stdout.flush()
if MODE == "no-read":
    for number in range(5000):
        send({"jsonrpc": "2.0", "id": f"r{number}", "method": "sampling/createMessage"})
    time.sleep(60)
if MODE == "silent":
    time.sleep(60)
if MODE == "grandchild":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    Path(os.environ["WARD_STUB_PID"]).write_text(str(child.pid))
    time.sleep(60)

first = True
initialized = False
for raw in sys.stdin:
    message = json.loads(raw)
    record(message)
    method = message.get("method")
    if "result" in message or "error" in message:
        continue
    if MODE == "april2025":
        # The April 2025 SDK is silent on the probe and closes if the same process gets initialize.
        if first and method == "server/discover":
            first = False
            continue
        if method == "initialize" and not first:
            sys.exit(1)
    first = False
    meta_version = (
        (message.get("params") or {})
        .get("_meta", {})
        .get("io.modelcontextprotocol/protocolVersion")
    )
    if method == "server/discover":
        if MODE in ("legacy", "april2025"):
            fail(message, -32601)
        elif MODE == "unsupported" and meta_version == "2026-07-28":
            fail(message, -32602, {"supported": ["2025-11-25", "2026-09-01"]})
        elif MODE == "unsupported-old":
            fail(message, -32602, {"supported": ["2025-06-18", "2025-11-25"]})
        else:
            reply(message, {"supportedVersions": [meta_version], "serverInfo": {"name": CANARY}})
    elif method == "initialize":
        reply(
            message,
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": CANARY},
            },
        )
    elif method == "notifications/initialized":
        initialized = True
    elif method == "tools/list":
        if MODE in ("legacy", "april2025") and not initialized:
            fail(message, -32600)
        elif MODE == "unsupported" and meta_version != "2026-09-01":
            fail(message, -32602, {"supported": ["2026-09-01"]})
        elif MODE == "requests":
            send({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage", "params": {}})
            send({"jsonrpc": "2.0", "id": "s2", "method": "elicitation/create", "params": {}})
            send({"jsonrpc": "2.0", "id": "s3", "method": "ping"})
            send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": CANARY}})
            # Wait for the three answers so that the log holds them before the list is returned.
            for _ in range(3):
                record(json.loads(sys.stdin.readline()))
            reply(message, page(message))
        else:
            reply(message, page(message))
    else:
        fail(message, -32601)
