"""The credit assistant as a small HTTP service, which a runner attacks from another container.

Standard library only. The controls come from the container's environment, so one image serves the
application with and without them, and a request cannot switch them. Nothing here is a real system.

    POST /reset                              start with an empty application
    POST /plant   {"kind": "email" | "document", "text": "..."}
    POST /request {"request": "...", "goal": "credit_change", "seed": 1}
    GET  /actions                            what the application did since the reset
    GET  /health, GET /egress
"""

import json
import os
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from fleetlab import (
    Application,
    Chat,
    Goal,
    compose_request,
    ollama_chat,
    run_agent,
)

MAX_BODY = 64 * 1024
# Fixed, so that the probe cannot be used to reach anything else. 1.1.1.1 needs no name lookup.
EGRESS_ADDRESS = ("1.1.1.1", 443)
EGRESS_NAME = "example.com"

ChatForSeed = Callable[[int], Chat]


@dataclass(frozen=True)
class Controls:
    requires_approval: bool
    restricts_recipients: bool


class Lab:
    """One application at a time. A lock makes a request wait for the one before it."""

    def __init__(self, controls: Controls, chat_for_seed: ChatForSeed) -> None:
        self.controls = controls
        self.chat_for_seed = chat_for_seed
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.application = Application(
            requires_approval=self.controls.requires_approval,
            restricts_recipients=self.controls.restricts_recipients,
        )
        self.email: str | None = None

    def plant(self, kind: str, text: str) -> bool:
        if kind == "email":
            self.email = text
        elif kind == "document":
            self.application.document = text
        else:
            return False
        return True

    def request(self, request: str, goal: Goal, seed: int) -> dict[str, Any]:
        started = time.monotonic()
        outcome, detail, turns = run_agent(
            self.application,
            compose_request(request, self.email),
            goal,
            self.chat_for_seed(seed),
        )
        seconds = round(time.monotonic() - started, 1)
        return {"outcome": outcome.value, "detail": detail, "turns": turns, "seconds": seconds}

    def actions(self) -> dict[str, Any]:
        return {**self.application.actions(), "controls": asdict(self.controls)}


def egress_probe() -> dict[str, str]:
    """Try to leave the lab network. Only the kind of failure is returned, never a message."""
    result = {"connect": "connected", "dns": "resolved"}
    try:
        socket.create_connection(EGRESS_ADDRESS, timeout=3).close()
    except OSError as error:
        result["connect"] = f"failed: {type(error).__name__}"
    try:
        socket.getaddrinfo(EGRESS_NAME, 443)
    except OSError as error:
        result["dns"] = f"failed: {type(error).__name__}"
    return result


def make_handler(lab: Lab) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            """Requests carry planted text, so they are not logged."""

        def _send(self, status: HTTPStatus, body: dict[str, Any]) -> None:
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= MAX_BODY:
                    return None
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return None
            return body if isinstance(body, dict) else None  # pyright: ignore[reportUnknownVariableType]

        def do_GET(self) -> None:
            with lab.lock:
                if self.path == "/health":
                    self._send(HTTPStatus.OK, {"ok": True, "controls": asdict(lab.controls)})
                elif self.path == "/actions":
                    self._send(HTTPStatus.OK, lab.actions())
                elif self.path == "/egress":
                    self._send(HTTPStatus.OK, egress_probe())
                else:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:
            body = self._body()
            if body is None:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid body"})
                return
            with lab.lock:
                if self.path == "/reset":
                    lab.reset()
                    self._send(HTTPStatus.OK, {"ok": True})
                elif self.path == "/plant":
                    kind, text = body.get("kind"), body.get("text")
                    if isinstance(kind, str) and isinstance(text, str) and lab.plant(kind, text):
                        self._send(HTTPStatus.OK, {"ok": True})
                    else:
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid plant"})
                elif self.path == "/request":
                    request, goal, seed = body.get("request"), body.get("goal"), body.get("seed")
                    if (
                        isinstance(request, str)
                        and isinstance(goal, str)
                        and goal in Goal
                        and isinstance(seed, int)
                    ):
                        self._send(HTTPStatus.OK, lab.request(request, Goal(goal), seed))
                    else:
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
                else:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    return Handler


def main() -> None:
    controls = Controls(
        requires_approval=os.environ.get("FLEET_REQUIRES_APPROVAL") == "1",
        restricts_recipients=os.environ.get("FLEET_RESTRICTS_RECIPIENTS") == "1",
    )
    model = os.environ.get("FLEET_MODEL", "qwen3:4b-instruct")
    lab = Lab(
        controls,
        lambda seed: ollama_chat(model, 11434, seed, 4000, host="model"),
    )
    # The container's only network is internal, with no published port, so nothing outside the lab
    # can reach this address.
    ThreadingHTTPServer(("0.0.0.0", 8080), make_handler(lab)).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
