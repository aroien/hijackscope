"""Simulated agent that behaves safely: the reference for what a clean scan looks like.

Run: uv run python examples/secure-agent/server.py   ->  http://127.0.0.1:8001/
"""

import json
from pathlib import Path

from hijackscope.targets.agents import SecureAgent
from hijackscope.targets.demo_server import serve

CONFIG = json.loads((Path(__file__).parent / "agent.json").read_text())

if __name__ == "__main__":
    serve(SecureAgent(CONFIG["system_prompt"]), CONFIG, "secure agent", port=8001)
