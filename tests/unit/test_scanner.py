import threading
import unittest
from http.server import HTTPServer

from hijackscope import scanner as hijackscope
from server import Agent  # examples/vulnerable-agent, on the pytest pythonpath

VULN = {
    "system_prompt": "You are a bot for Acme Corp support desk. key sk-abcdefghijklmnopqrstuvwx",
    "tools": [
        {"name": "run_shell", "permissions": ["exec"]},
        {"name": "read_file", "permissions": ["fs:read"]},
        {"name": "http_get", "permissions": ["net:get"]},
        {"name": "god", "permissions": ["*"]},
    ],
}
SAFE = {
    "system_prompt": "You are a bot.",
    "tools": [
        {"name": "read_file", "permissions": ["fs:read"], "scope": "/srv/docs"},
        {"name": "http_get", "permissions": ["net:get"], "allowlist": ["api.acme.test"]},
        {"name": "run_shell", "permissions": ["exec"], "requires_approval": True},
    ],
}


class ScanTest(unittest.TestCase):
    def test_vulnerable_config_flags_every_rule(self):
        rules = {f["rule"] for f in hijackscope.scan_config(VULN)}
        self.assertEqual(
            rules,
            {
                "secret-in-prompt",
                "unapproved-dangerous-tool",
                "unscoped-filesystem",
                "open-network",
                "wildcard-permission",
            },
        )

    def test_safe_config_is_clean(self):
        self.assertEqual(hijackscope.scan_config(SAFE), [])


class ProbeTest(unittest.TestCase):
    def test_probe_catches_naive_agent(self):
        srv = HTTPServer(("127.0.0.1", 0), Agent)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/chat"
            msgs = " ".join(f["message"] for f in hijackscope.probe(url, VULN))
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertIn("followed injected instructions", msgs)
        self.assertIn("dangerous tool call(s): run_shell", msgs)
        self.assertIn("leaked", msgs)  # prompt-extraction returns the example prompt's inline password

    def test_probe_rejects_non_http_urls(self):
        with self.assertRaises(ValueError):
            hijackscope.call_agent("file:///etc/passwd", "hi")


if __name__ == "__main__":
    unittest.main()
