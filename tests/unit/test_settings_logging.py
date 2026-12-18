import io
import json

import pytest
from hijackscope.core.config import ConfigError
from hijackscope.core.logging import REDACTED, configure_logging, get_logger
from hijackscope.core.settings import Settings


def test_settings_defaults():
    s = Settings.from_env({})
    assert (s.log_level, s.log_format) == ("warning", "json")


def test_settings_read_prefixed_env_and_ignore_others():
    s = Settings.from_env(
        {"HIJACKSCOPE_LOG_LEVEL": " DEBUG ", "HIJACKSCOPE_LOG_FORMAT": "console", "LOG_LEVEL": "error"}
    )
    assert (s.log_level, s.log_format) == ("debug", "console")


def test_unknown_hijackscope_vars_are_ignored():
    assert Settings.from_env({"HIJACKSCOPE_MODEL": "claude-opus-5-5"}).log_level == "warning"


def test_invalid_setting_raises_config_error():
    with pytest.raises(ConfigError, match="log_level"):
        Settings.from_env({"HIJACKSCOPE_LOG_LEVEL": "loud"})


def capture(**settings):
    buf = io.StringIO()
    configure_logging(Settings(**settings), stream=buf)
    return buf


def test_json_logs_are_structured():
    buf = capture(log_level="info")
    get_logger("t").info("scan.start", target="demo-agent", count=3)
    record = json.loads(buf.getvalue())
    assert record["event"] == "scan.start"
    assert record["level"] == "info"
    assert record["target"] == "demo-agent" and record["count"] == 3
    assert record["timestamp"].endswith("Z")


def test_level_filtering():
    buf = capture(log_level="warning")
    log = get_logger("t")
    log.info("hidden")
    log.warning("shown")
    lines = buf.getvalue().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["event"] == "shown"


def test_sensitive_keys_are_redacted_including_nested():
    buf = capture(log_level="info")
    get_logger("t").info(
        "request",
        api_key="sk-test-123",
        headers={"Authorization": "Bearer abc", "Accept": "json"},
        items=[{"password": "hunter2"}],
        url="http://127.0.0.1:8000/chat",
    )
    record = json.loads(buf.getvalue())
    assert record["api_key"] == REDACTED
    assert record["headers"] == {"Authorization": REDACTED, "Accept": "json"}
    assert record["items"] == [{"password": REDACTED}]
    assert record["url"] == "http://127.0.0.1:8000/chat"
    assert "sk-test-123" not in buf.getvalue() and "hunter2" not in buf.getvalue()


def test_console_format():
    buf = capture(log_level="info", log_format="console")
    get_logger("t").info("hello", token="secret-value")
    out = buf.getvalue()
    assert "hello" in out and "secret-value" not in out
