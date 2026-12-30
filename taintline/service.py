"""HTTP entry point for the authenticated AgentTaint evaluation service."""
from __future__ import annotations

import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .engine import evaluate
from .mcp import ValidationError

MAX_BODY = 16000


def json_response(handler: BaseHTTPRequestHandler, status: int, data: dict) -> None:
    body = json.dumps(data).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def report(exc: Exception) -> None:
    dsn = os.environ.get("SENTRY_DSN")
    if not dsn:
        return
    try:
        import sentry_sdk
        sentry_sdk.capture_exception(exc)
        sentry_sdk.flush(timeout=2)
    except Exception:
        pass


def init_monitoring() -> None:
    dsn = os.environ.get("SENTRY_DSN")
    if dsn:
        import sentry_sdk
        sentry_sdk.init(
            dsn=dsn,
            send_default_pii=False,
            traces_sample_rate=0.1,
            max_request_body_size="never",
            include_local_variables=False,
        )


init_monitoring()


def process(authorization: str, body: bytes) -> tuple[int, dict]:
    secret = os.environ.get("TAINTLINE_SHARED_SECRET", "")
    if not secret:
        return 503, {"error": "The inspection service is not configured."}
    if not hmac.compare_digest(authorization.encode("utf-8"), ("Bearer " + secret).encode("utf-8")):
        return 401, {"error": "Unauthorized"}
    if len(body) > MAX_BODY:
        return 413, {"error": "Request too large."}
    try:
        return 200, evaluate(json.loads(body))
    except (ValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return 400, {"error": str(exc) if isinstance(exc, ValidationError) else "Invalid JSON."}
    except Exception as exc:
        report(exc)
        print("Inspection failed: " + type(exc).__name__, file=sys.stderr)
        return 500, {"error": "Inspection failed closed."}


class EvaluationHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/evaluate":
            json_response(self, 200, {"ok": True, "service": "taintline-agenttaint"})
        else:
            json_response(self, 404, {"error": "Not found"})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/evaluate":
            json_response(self, 404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            json_response(self, 400, {"error": "Invalid Content-Length"})
            return
        if length < 0 or length > MAX_BODY:
            json_response(self, 413, {"error": "Request too large."})
            return
        body = self.rfile.read(length)
        status, data = process(self.headers.get("Authorization", ""), body)
        json_response(self, status, data)

    def log_message(self, format: str, *args: object) -> None:
        pass


def main() -> None:
    port = int(os.environ.get("TAINTLINE_PORT", "8787"))
    server = ThreadingHTTPServer(("127.0.0.1", port), EvaluationHandler)
    print(f"AgentTaint evaluation service listening on http://127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
