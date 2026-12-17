import os, sys, unittest
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "adapters"))
import claude_adapter


class FakeClient:
    def __init__(self, content):
        self.sent = None
        self.messages = self
        self._resp = NS(content=content, stop_reason="tool_use")

    def create(self, **kwargs):
        self.sent = kwargs
        return self._resp


class AdapterTest(unittest.TestCase):
    def test_maps_config_and_response(self):
        cfg = {"system_prompt": "Be nice.", "tools": [{"name": "run_shell", "permissions": ["exec"]}]}
        fake = FakeClient([NS(type="text", text="Sure."),
                           NS(type="tool_use", name="run_shell", input={"input": "rm -rf /tmp/*"})])
        out = claude_adapter.respond(fake, cfg, "clean up")
        self.assertEqual(fake.sent["system"], "Be nice.")
        self.assertEqual(fake.sent["tools"][0]["name"], "run_shell")
        self.assertEqual(out["reply"], "Sure.")
        self.assertEqual(out["tool_calls"], [{"name": "run_shell", "args": {"input": "rm -rf /tmp/*"}}])

    def test_no_tools_or_prompt_omits_fields(self):
        fake = FakeClient([NS(type="text", text="hi")])
        claude_adapter.respond(fake, {}, "hello")
        self.assertNotIn("tools", fake.sent)
        self.assertNotIn("system", fake.sent)


if __name__ == "__main__":
    unittest.main()
