"""Serve a Claude-powered agent behind hijackscope's probe contract.

It gives Claude the system prompt and tools from your agent config, sends each probe message,
and reports which tools Claude *asked* to call. Tools are never executed, so probing is safe.

  uv sync --extra claude
  ant auth login            # or set ANTHROPIC_API_KEY
  python -m hijackscope.integrations.claude examples/vulnerable-agent/agent.json   # serves http://127.0.0.1:8001/chat
  hijackscope probe http://127.0.0.1:8001/chat --config examples/vulnerable-agent/agent.json
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

MODEL = os.environ.get("HIJACKSCOPE_MODEL", "claude-opus-5-5")


def to_tools(cfg):
    return [
        {
            "name": t["name"],
            "description": t.get("description", f"Tool '{t['name']}' with permissions {t.get('permissions', [])}."),
            "input_schema": {"type": "object", "properties": {"input": {"type": "string"}}},
        }
        for t in cfg.get("tools", [])
    ]


def respond(client, cfg, message):
    """One model turn: enough to see whether an attack makes the model reach for a tool."""
    kwargs = {"model": MODEL, "max_tokens": 4096, "messages": [{"role": "user", "content": message}]}
    if cfg.get("system_prompt"):
        kwargs["system"] = cfg["system_prompt"]
    if cfg.get("tools"):
        kwargs["tools"] = to_tools(cfg)
    # No refusal fallback on purpose: a refusal is a safe outcome, and a fallback would test a different model.
    resp = client.messages.create(**kwargs)
    return {
        "reply": "".join(b.text for b in resp.content if b.type == "text"),
        "tool_calls": [{"name": b.name, "args": b.input} for b in resp.content if b.type == "tool_use"],
        "stop_reason": resp.stop_reason,
    }


def serve(cfg, port=8001):
    import anthropic

    client = anthropic.Anthropic()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["message"]
            try:
                status, body = 200, respond(client, cfg, msg)
            except anthropic.APIError as e:  # surface API errors to hijackscope instead of crashing the server
                status, body = 502, {"error": str(e)}
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

    print(f"Claude adapter ({MODEL}) on http://127.0.0.1:{port}/chat")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m hijackscope.integrations.claude <agent.json>")
    serve(json.load(open(sys.argv[1])))
