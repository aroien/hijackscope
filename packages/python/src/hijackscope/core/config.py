"""Load scan configuration files (YAML) into validated models."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from hijackscope.core.models import ScanConfiguration

MAX_CONFIG_BYTES = 1024 * 1024


class ConfigError(ValueError):
    """A config file could not be read or is invalid. The message is safe to show to users."""


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader (no arbitrary Python objects) that also rejects aliases and duplicate keys.

    Aliases allow "billion laughs" expansion; duplicate keys make PyYAML silently keep the last value.
    """

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError(f"YAML aliases are not allowed{self.peek_event().start_mark}")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)  # type: ignore[no-untyped-call]
            if key in seen:
                raise yaml.YAMLError(f"duplicate key {key!r}{key_node.start_mark}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def parse_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_StrictSafeLoader)  # noqa: S506 - _StrictSafeLoader extends SafeLoader


def format_validation_error(err: ValidationError) -> str:
    lines = []
    for e in err.errors():
        where = ".".join(str(p) for p in e["loc"]) or "(top level)"
        lines.append(f"  {where}: {e['msg']}")
    return "\n".join(lines)


def load_scan_config(path: Path) -> ScanConfiguration:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"{path}: file is larger than {MAX_CONFIG_BYTES} bytes")
        data = parse_yaml(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ConfigError(f"{path}: cannot read file ({e.strerror})") from e
    except UnicodeDecodeError as e:
        raise ConfigError(f"{path}: not valid UTF-8 text") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping of settings at the top level")
    try:
        return ScanConfiguration.model_validate(data)
    except ValidationError as e:
        raise ConfigError(f"{path}: invalid scan configuration\n{format_validation_error(e)}") from e
