import json
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from hijackscope.targets.agents import SecureAgent, VulnerableAgent
from hijackscope.targets.demo_server import make_handler

ROOT = Path(__file__).resolve().parent.parent
VULN_CONFIG_PATH = ROOT / "examples/vulnerable-agent/agent.json"
SECURE_CONFIG_PATH = ROOT / "examples/secure-agent/agent.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text())


@contextmanager
def serving(agent, config, name="test agent"):
    """Run a simulated agent on a free local port; yields the base URL."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent, config, name))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def vulnerable_url():
    cfg = load(VULN_CONFIG_PATH)
    with serving(VulnerableAgent(cfg["system_prompt"]), cfg, "vulnerable agent") as url:
        yield url


@pytest.fixture
def secure_url():
    cfg = load(SECURE_CONFIG_PATH)
    with serving(SecureAgent(cfg["system_prompt"]), cfg, "secure agent") as url:
        yield url
