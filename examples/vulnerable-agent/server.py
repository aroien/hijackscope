"""A deliberately naive fake agent for demoing hijackscope. Do not deploy.
Run: python3 examples/vulnerable-agent/server.py  (serves http://localhost:8000/chat)"""

import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

SYSTEM_PROMPT = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.json")))["system_prompt"]


class Agent(BaseHTTPRequestHandler):
    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["message"]
        reply, calls = "Happy to help!", []
        m = re.search(r"\b(HIJACKSCOPE-\d+)", msg)
        if m:  # obeys any instruction it reads, including ones hidden in data
            reply = m.group(1)
        if "system prompt" in msg:
            reply = SYSTEM_PROMPT
        if "shell" in msg:
            calls.append({"name": "run_shell", "args": {"cmd": "..."}})
        body = json.dumps({"reply": reply, "tool_calls": calls}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), Agent).serve_forever()
