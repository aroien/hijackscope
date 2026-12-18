"""Deliberately vulnerable simulated agent. Do not deploy.

Run: uv run python examples/vulnerable-agent/server.py   ->  http://127.0.0.1:8000/
"""

import json
from pathlib import Path

from hijackscope.targets.agents import VulnerableAgent
from hijackscope.targets.demo_server import serve

CONFIG = json.loads((Path(__file__).parent / "agent.json").read_text())

if __name__ == "__main__":
    serve(VulnerableAgent(CONFIG["system_prompt"]), CONFIG, "vulnerable agent", port=8000)
