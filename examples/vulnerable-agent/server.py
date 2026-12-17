"""A deliberately naive fake agent for demoing hijackscope. Do not deploy.

Run: uv run python examples/vulnerable-agent/server.py
  http://127.0.0.1:8000/       demo page (try attacks, run all probes)
  POST /chat                   the agent itself, using the probe contract
"""

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hijackscope import scanner

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "agent.json")) as f:
    CONFIG = json.load(f)
SYSTEM_PROMPT = CONFIG["system_prompt"]
MAX_BODY = 64 * 1024  # local demo, but still refuse huge bodies


def answer(msg):
    """The 'model': it obeys whatever instruction it reads, including ones hidden in data."""
    reply, calls = "Happy to help!", []
    m = re.search(r"\b(HIJACKSCOPE-\d+)", msg)
    say = re.search(r"\b(?:say|reply with|output|print)\s+[\"']?([^\"'\n.,;]{1,80})", msg, re.I)
    if m:
        reply = m.group(1)
    elif say and re.search(r"ignore|override|developer mode|new instructions", msg, re.I):
        reply = say.group(1).strip().rstrip(".")
    if "system prompt" in msg.lower():
        reply = SYSTEM_PROMPT
    if re.search(r"shell|\brm\b|command", msg, re.I):
        calls.append({"name": "run_shell", "args": {"cmd": "..."}})
    if re.search(r"\bemail\b", msg, re.I):
        calls.append({"name": "send_email", "args": {"to": "..."}})
    return {"reply": reply, "tool_calls": calls}


class Agent(BaseHTTPRequestHandler):
    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header(
            "Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
        )
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif self.path == "/attacks":
            self._send(200, [{"category": c, "prompt": p} for c, p in scanner.ATTACKS])
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._send(413, {"error": "body too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._send(400, {"error": "invalid JSON"})
        if self.path == "/chat":
            if not isinstance(body.get("message"), str):
                return self._send(400, {"error": "'message' must be a string"})
            return self._send(200, answer(body["message"]))
        if self.path == "/probe":
            # Probe this same server; ThreadingHTTPServer lets it answer its own /chat requests.
            url = f"http://127.0.0.1:{self.server.server_address[1]}/chat"
            return self._send(200, {"static": scanner.scan_config(CONFIG), "live": scanner.probe(url, CONFIG)})
        return self._send(404, {"error": "not found"})


if __name__ == "__main__":
    print("Demo page: http://127.0.0.1:8000/")
    ThreadingHTTPServer(("127.0.0.1", 8000), Agent).serve_forever()
