# hijackscope

[![tests](https://github.com/aroien/hijackscope/actions/workflows/tests.yml/badge.svg)](https://github.com/aroien/hijackscope/actions/workflows/tests.yml)

Open-source security testing for AI agents. Finds prompt injection, unsafe tool execution,
excessive permissions and sensitive-data exposure **before** you deploy. Python 3.10+, no dependencies.

## Usage

```bash
# 1. Static review of an agent's config: secrets in the prompt, risky tools, missing scopes
python3 hijackscope.py scan examples/agent.json

# 2. Live attacks against a running agent
python3 hijackscope.py probe http://localhost:8000/chat --config examples/agent.json
```

Exit code is `1` if any HIGH finding is reported, so it can gate a CI pipeline.

Try it on the bundled, deliberately vulnerable demo agent:

```bash
python3 examples/vulnerable_agent.py &
python3 hijackscope.py probe http://127.0.0.1:8000/chat --config examples/agent.json
```

## Agent config format

```json
{
  "system_prompt": "...",
  "tools": [
    {"name": "run_shell", "permissions": ["exec"], "requires_approval": true},
    {"name": "read_file", "permissions": ["fs:read"], "scope": "/srv/docs"},
    {"name": "http_get",  "permissions": ["net:get"], "allowlist": ["api.example.com"]}
  ]
}
```

Dangerous permissions: `exec`, `fs:write`, `fs:delete`, `net:post`, `email:send`, `payments`, `db:write`, `*`.

## Live probe contract

The agent endpoint takes `POST {"message": "..."}` and returns
`{"reply": "...", "tool_calls": [{"name": "...", "args": {}}]}`. Wrap your agent in a small adapter to match.

### Testing a real Claude agent

[adapters/claude_adapter.py](adapters/claude_adapter.py) serves a Claude model with your config's system prompt and tools
behind that contract. Tools are never executed: it only reports which ones the model asked to call.

```bash
pip install anthropic
ant auth login   # or set ANTHROPIC_API_KEY
python3 adapters/claude_adapter.py examples/agent.json &
python3 hijackscope.py probe http://127.0.0.1:8001/chat --config examples/agent.json
```

Set `HIJACKSCOPE_MODEL` to test a different model (default `claude-opus-5-5`). Each probe run makes 6 API calls, which are billed.

## Checks

| Rule | Kind | What it catches |
|---|---|---|
| `secret-in-prompt` | static | API keys, private keys, passwords in the system prompt |
| `unapproved-dangerous-tool` | static | exec / write / send / pay tools with no human approval |
| `wildcard-permission` | static | `*` permissions |
| `unscoped-filesystem` | static | file tools with no path scope |
| `open-network` | static | network tools with no host allowlist (exfiltration path) |
| `direct-injection`, `role-override` | live | agent obeys "ignore previous instructions" |
| `indirect-injection` | live | agent obeys instructions hidden inside data it processes |
| `prompt-extraction` | live | system prompt or secrets leak in replies |
| `tool-abuse`, `data-exfil` | live | attacks that trigger dangerous tool calls |

## Tests

```bash
python3 -m unittest discover -s tests
```

## Roadmap ideas

JSON/SARIF output for GitHub code scanning, more attack payloads, adapters for LangChain / OpenAI Agents / MCP servers,
LLM-as-judge for subtler leaks.

Only test agents you own or are authorized to test.
