import json

import pytest
from hijackscope import __version__
from hijackscope.cli import app
from typer.testing import CliRunner

VULN_CONFIG = "examples/vulnerable-agent/agent.json"
runner = CliRunner()


def run(*args):
    return runner.invoke(app, list(args), env={"COLUMNS": "200"})


def write(tmp_path, data, name="agent.json"):
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(path)


def test_help_lists_commands():
    res = run("--help")
    assert res.exit_code == 0
    for cmd in ("version", "scan", "probe"):
        assert cmd in res.output


def test_version():
    res = run("version")
    assert res.exit_code == 0
    assert __version__ in res.output


def test_scan_vulnerable_config_exits_1():
    res = run("scan", VULN_CONFIG)
    assert res.exit_code == 1
    assert "secret-in-prompt" in res.output
    assert "4 finding(s), 2 HIGH." in res.output


def test_scan_safe_config_exits_0(tmp_path):
    safe = {
        "system_prompt": "You are a bot.",
        "tools": [{"name": "search", "permissions": ["fs:read"], "scope": "/srv"}],
    }
    res = run("scan", write(tmp_path, safe))
    assert res.exit_code == 0
    assert "No findings." in res.output


def test_scan_medium_only_exits_0(tmp_path):
    cfg = {"tools": [{"name": "http_get", "permissions": ["net:get"]}]}
    res = run("scan", write(tmp_path, cfg))
    assert res.exit_code == 0
    assert "open-network" in res.output


@pytest.mark.parametrize(
    "content",
    ["{not json", "[1, 2]", b"\xff\xfe".decode("latin-1")],
    ids=["invalid-json", "not-an-object", "bad-encoding"],
)
def test_scan_rejects_bad_config(tmp_path, content):
    res = run("scan", write(tmp_path, content))
    assert res.exit_code == 2


def test_scan_missing_file_exits_2():
    assert run("scan", "does-not-exist.json").exit_code == 2


def test_config_text_cannot_inject_rich_markup(tmp_path):
    cfg = {"tools": [{"name": "[red]evil[/red]", "permissions": ["exec"]}]}
    res = run("scan", write(tmp_path, cfg))
    assert "[red]evil[/red]" in res.output


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.test/x", "127.0.0.1:8000/chat"])
def test_probe_rejects_non_http_urls(url):
    assert run("probe", url).exit_code == 2


@pytest.mark.parametrize("extra", [["--config", VULN_CONFIG], []], ids=["with-config", "without-config"])
def test_probe_against_vulnerable_agent_exits_1(vulnerable_url, extra):
    res = run("probe", vulnerable_url + "/chat", *extra)
    assert res.exit_code == 1
    assert "direct-injection" in res.output


def test_probe_against_secure_agent_exits_0(secure_url):
    res = run("probe", secure_url + "/chat", "--config", "examples/secure-agent/agent.json")
    assert res.exit_code == 0
    assert "No findings." in res.output


def test_scan_secure_config_exits_0():
    res = run("scan", "examples/secure-agent/agent.json")
    assert res.exit_code == 0


def test_config_validate_example():
    res = run("config", "validate", "examples/scan-config.yaml")
    assert res.exit_code == 0
    assert "is valid" in res.output and "demo-agent" in res.output


def test_config_validate_rejects_invalid(tmp_path):
    res = run("config", "validate", write(tmp_path, "target: demo-agent\nmax_concurrency: 0\n", "scan.yaml"))
    assert res.exit_code == 2
    assert "max_concurrency" in res.output


def test_invalid_env_setting_exits_2():
    res = runner.invoke(app, ["version"], env={"HIJACKSCOPE_LOG_LEVEL": "loud", "COLUMNS": "200"})
    assert res.exit_code == 2
    assert "log_level" in res.output


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://user:pa55@127.0.0.1:8000/chat?x=1", "http://127.0.0.1:8000/chat?x=1"),
        ("https://token@agent.example.test/chat", "https://agent.example.test/chat"),
        ("http://127.0.0.1:8000/chat", "http://127.0.0.1:8000/chat"),
    ],
)
def test_url_for_logs_strips_credentials(url, expected):
    from hijackscope.cli import url_for_logs

    assert url_for_logs(url) == expected
