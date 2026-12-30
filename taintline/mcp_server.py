"""Guarded stdio MCP server that publishes decisions to a Taintline workspace."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .engine import Session
from .mcp import READ_TOOLS, ValidationError, WorkspaceMCP, serve, validate_arguments


class Remote:
    def __init__(self, site_url: str, token: str):
        if not (site_url.startswith("https://") or site_url.startswith("http://127.0.0.1:") or site_url.startswith("http://localhost:")):
            raise ValidationError("TAINTLINE_SITE_URL must use HTTPS or localhost.")
        self.site_url = site_url.rstrip("/")
        self.token = token

    def post(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            self.site_url + path,
            data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Taintline returned HTTP {exc.code}; the call was not executed.") from None
        except (urllib.error.URLError, TimeoutError):
            raise RuntimeError("Taintline is unreachable; the call was not executed.") from None


class GuardedMCP:
    def __init__(self, remote: Any, task: str, wait_seconds: float = 60, poll_seconds: float = 1):
        self.remote = remote
        self.session = Session(task, agent="connected-mcp", execute_writes=True)
        self.wait_seconds = wait_seconds
        self.poll_seconds = poll_seconds
        self.run_id: str | None = None
        self.lock = threading.Lock()

    def dispatch(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if isinstance(message, dict) and message.get("jsonrpc") == "2.0" and message.get("method") == "tools/call" and "id" in message:
            with self.lock:
                params = message.get("params")
                try:
                    if not isinstance(params, dict):
                        raise ValidationError("Invalid params")
                    result = self._call(params.get("name"), params.get("arguments", {}))
                except (ValidationError, RuntimeError) as exc:
                    result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
                return {"jsonrpc": "2.0", "id": message["id"], "result": result}
        return WorkspaceMCP().dispatch(message)

    def _call(self, tool: Any, arguments: Any) -> dict[str, Any]:
        args = validate_arguments(tool, arguments)
        if len(self.session.events) >= 80:
            raise RuntimeError("This MCP session reached its event limit. Restart the server.")
        if self.run_id is None:
            initial = self._publish([dict(self.session.events[0])], start=True)
            self.run_id = initial["runId"]

        start = len(self.session.events)
        server = self.session.server
        # Read calls pass through AgentTaint. Writes are forwarded only after Convex
        # records the decision and confirms that workspace controls permit them.
        original = server.dispatch
        captured: dict[str, str] = {}

        def deferred(message: dict[str, Any]) -> dict[str, Any] | None:
            if tool not in READ_TOOLS and message.get("method") == "tools/call":
                captured["pending"] = tool
                return {"jsonrpc": "2.0", "id": message["id"],
                        "result": {"content": [{"type": "text", "text": "pending publication"}], "isError": False}}
            return original(message)

        server.dispatch = deferred  # type: ignore[method-assign]
        try:
            event = self.session.call(tool, args)
        finally:
            server.dispatch = original  # type: ignore[method-assign]

        published = self._publish(self.session.events[start:])
        status = published["status"]
        event_id = published.get("eventId")

        if status == "pending":
            deadline = time.monotonic() + self.wait_seconds
            while status == "pending" and time.monotonic() < deadline:
                time.sleep(self.poll_seconds)
                status = self.remote.post("/mcp/status", {"eventId": event_id})["status"]

        if status not in ("completed", "approved"):
            reason = {
                "blocked": event["explanation"] if event["decision"] == "BLOCK" else "Blocked by workspace controls.",
                "denied": "The reviewer denied this tool call.",
                "expired": "The approval request expired.",
                "pending": "This tool call is still waiting for review. It has not been executed by this MCP server.",
            }.get(status, "The tool call was not authorized.")
            return {"content": [{"type": "text", "text": f"{event['decision']}: {reason}"}], "isError": True}

        if tool in READ_TOOLS:
            output = self.session.events[start + 1]["content"]
        else:
            # Claim execution once; Convex rechecks workspace controls at this point.
            claimed = self.remote.post("/mcp/execute", {"eventId": event_id, "hash": event["hash"]})
            if not claimed.get("ok"):
                return {"content": [{"type": "text", "text": "Workspace controls prevented execution."}], "isError": True}
            output = self.session._forward(tool, args)
        return {"content": [{"type": "text", "text": output}], "isError": False}

    def _publish(self, events: list[dict[str, Any]], start: bool = False) -> dict[str, Any]:
        clean = []
        for e in events:
            # Convex identifies sources by their original span IDs.
            item = {k: v for k, v in e.items() if k not in ("seq", "executed")}
            clean.append(item)
        body: dict[str, Any] = {"events": clean}
        if start:
            body["task"] = self.session.task
        else:
            body["runId"] = self.run_id
        return self.remote.post("/mcp/events", body)


def main() -> None:
    site = os.environ.get("TAINTLINE_SITE_URL", "")
    token = os.environ.get("TAINTLINE_MCP_TOKEN", "")
    task = os.environ.get("TAINTLINE_TASK", "")
    if not site or not token or not task:
        print("Set TAINTLINE_SITE_URL, TAINTLINE_MCP_TOKEN and TAINTLINE_TASK.", file=sys.stderr)
        raise SystemExit(2)
    serve(GuardedMCP(Remote(site, token), task))


if __name__ == "__main__":
    main()
