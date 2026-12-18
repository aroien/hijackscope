import pytest
from hijackscope.core.config import MAX_CONFIG_BYTES, ConfigError, load_scan_config
from hijackscope.core.models import ScanConfiguration

EXAMPLE = "examples/scan-config.yaml"


def write(tmp_path, text, name="scan.yaml"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_example_config_loads():
    from pathlib import Path

    cfg = load_scan_config(Path(EXAMPLE))
    assert isinstance(cfg, ScanConfiguration)
    assert cfg.target == "demo-agent"
    assert cfg.store_raw_responses is False


def test_minimal_config_uses_defaults(tmp_path):
    cfg = load_scan_config(write(tmp_path, "target: demo-agent\n"))
    assert (cfg.profile, cfg.timeout_seconds, cfg.max_concurrency) == ("basic", 30, 4)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("target: [unclosed", "invalid YAML"),
        ("- a\n- b\n", "expected a mapping"),
        ("", "expected a mapping"),
        ("target: demo-agent\ntimeout_seconds: 9999\n", "timeout_seconds"),
        ("target: demo-agent\nunknown_key: 1\n", "unknown_key"),
        ("profile: basic\n", "target"),
        ("target: demo-agent\ntarget: other\n", "duplicate key"),
        ("base: &b [x]\ntarget: demo-agent\ninclude_probes: *b\n", "aliases are not allowed"),
        ("target: !!python/object/apply:os.system ['echo pwned']\n", "invalid YAML"),
    ],
    ids=[
        "syntax-error", "list-at-top", "empty-file", "out-of-range", "unknown-key", "missing-target",
        "duplicate-key", "yaml-alias", "python-tag",
    ],
)  # fmt: skip
def test_invalid_configs_raise_readable_errors(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load_scan_config(write(tmp_path, text))


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read file"):
        load_scan_config(tmp_path / "nope.yaml")


def test_non_utf8_file(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_bytes(b"target: \xff\xfe\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_scan_config(p)


def test_oversized_file_is_rejected_before_parsing(tmp_path):
    p = write(tmp_path, "#" * (MAX_CONFIG_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_scan_config(p)
