"""Serve a simulated agent over HTTP with a small demo page. Local use only: binds to 127.0.0.1.

POST /chat    {"message": str} -> {"reply": str, "tool_calls": [...]}   (the probe contract)
GET  /        demo page;  GET /agent  which agent this is;  GET /attacks  built-in attacks
POST /probe   run the static scan and all live probes against this server
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from importlib.resources import files
from typing import Any, cast

from hijackscope import scanner
from hijackscope.targets.base import MockAgent

MAX_BODY = 64 * 1024
CSP = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"


def make_handler(agent: MockAgent, config: dict[str, Any], name: str) -> type[BaseHTTPRequestHandler]:
    page = files("hijackscope.targets").joinpath("demo_page.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: Any, ctype: str = "application/json") -> None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path == "/":
                self._send(200, page, "text/html; charset=utf-8")
            elif self.path == "/agent":
                self._send(200, {"name": name})
            elif self.path == "/attacks":
                self._send(200, [{"category": c, "prompt": p} for c, p in scanner.ATTACKS])
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, {"error": "invalid Content-Length"})
            if not 0 <= length <= MAX_BODY:
                return self._send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._send(400, {"error": "invalid JSON"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "body must be a JSON object"})
            if self.path == "/chat":
                if not isinstance(body.get("message"), str):
                    return self._send(400, {"error": "'message' must be a string"})
                return self._send(200, agent.respond([body["message"]]).model_dump(mode="json"))
            if self.path == "/probe":
                # Probe this same server; ThreadingHTTPServer lets it answer its own /chat requests.
                url = f"http://127.0.0.1:{cast(HTTPServer, self.server).server_port}/chat"
                return self._send(200, {"static": scanner.scan_config(config), "live": scanner.probe(url, config)})
            return self._send(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
            pass  # keep the terminal quiet; structured logging covers hijackscope itself

    return Handler


def serve(agent: MockAgent, config: dict[str, Any], name: str, port: int = 8000) -> None:
    print(f"{name}: demo page at http://127.0.0.1:{port}/  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), make_handler(agent, config, name)).serve_forever()
