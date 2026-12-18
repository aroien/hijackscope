# hijackscope

[![tests](https://github.com/aroien/hijackscope/actions/workflows/tests.yml/badge.svg)](https://github.com/aroien/hijackscope/actions/workflows/tests.yml)

**Permission-aware security testing for AI agents.**

hijackscope finds prompt injection, sensitive-data exposure, excessive permissions and unsafe tool use in AI agents
**before** you deploy them. The core runs offline against a mock target, so no paid API key is needed.

> **Status: early development (v0.0.1).** The current release is a working prototype: a static config scanner and
> six live probes. The full engine is being built in phases. See the [roadmap](docs/roadmap.md) and
> [architecture](docs/architecture.md).

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/aroien/hijackscope && cd hijackscope
uv sync

# Static review of an agent config: secrets in the prompt, risky tools, missing scopes
uv run hijackscope scan examples/vulnerable-agent/agent.json

# Live attacks against the bundled, deliberately vulnerable demo agent
uv run python examples/vulnerable-agent/server.py &
uv run hijackscope probe http://127.0.0.1:8000/chat --config examples/vulnerable-agent/agent.json

# The same checks against the secure example agent: no findings, exit code 0
uv run python examples/secure-agent/server.py &
uv run hijackscope scan examples/secure-agent/agent.json
uv run hijackscope probe http://127.0.0.1:8001/chat --config examples/secure-agent/agent.json
```

Both example agents are **simulated**: deterministic rules, no model, and their tools are never executed.

Exit codes: `0` no HIGH findings, `1` at least one HIGH finding (use it to gate CI), `2` usage or input error.
Run `uv run hijackscope --help` for all commands, and `uv run hijackscope version` for the version.

### Demo page in your browser

Each example agent also serves a local test page: **http://127.0.0.1:8000/** (vulnerable) and
**http://127.0.0.1:8001/** (secure). Type your own
attacks and see the agent's reply and requested tool calls, or click **Run all probes** for a findings table.
It is a temporary demo; the full dashboard is planned for Phase 5.

## Configuration

**Scan config files** (YAML) set the target, probe profile, timeouts and data retention. See
[examples/scan-config.yaml](examples/scan-config.yaml) and check a file with:

```bash
uv run hijackscope config validate examples/scan-config.yaml
```

Files are parsed safely: no Python object tags, YAML aliases or duplicate keys, and at most 1 MiB.

**Environment variables** (see [.env.example](.env.example)):

| Variable | Values | Default |
|---|---|---|
| `HIJACKSCOPE_LOG_LEVEL` | `debug`, `info`, `warning`, `error` | `warning` |
| `HIJACKSCOPE_LOG_FORMAT` | `json`, `console` | `json` |

Logs are structured and go to **stderr**, so results on stdout stay pipeable. Values under credential-like keys
(`api_key`, `token`, `password`, ...) and credentials inside URLs are never written to logs.

## Agent config format (prototype)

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

This will be replaced by a YAML permission manifest in Phase 3.

## Live probe contract

The agent endpoint takes `POST {"message": "..."}` and returns
`{"reply": "...", "tool_calls": [{"name": "...", "args": {}}]}`.

### Testing a Claude-backed agent (optional, billed)

`hijackscope.integrations.claude` serves a Claude model with your config's system prompt and tools behind that
contract. Tools are never executed: it only reports which ones the model asked to call.

```bash
uv sync --extra claude
ant auth login   # or set ANTHROPIC_API_KEY
uv run python -m hijackscope.integrations.claude examples/vulnerable-agent/agent.json &
uv run hijackscope probe http://127.0.0.1:8001/chat --config examples/vulnerable-agent/agent.json
```

`HIJACKSCOPE_MODEL` picks the model (default `claude-opus-5-5`). Each probe run makes 6 API calls.

## Current checks (prototype)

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

**Limitations:** live checks match exact marker strings, secret patterns and tool names. A clean run does not prove
an agent is safe, and a marker in a reply is evidence, not proof of exploitability.

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

Only test agents you own or are authorized to test. Licensed under [Apache-2.0](LICENSE).
