"""Process-wide settings from HIJACKSCOPE_* environment variables."""

import os
from collections.abc import Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from hijackscope.core.config import ConfigError, format_validation_error

PREFIX = "HIJACKSCOPE_"


class Settings(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    log_level: Literal["debug", "info", "warning", "error"] = "warning"
    log_format: Literal["json", "console"] = "json"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ
        # shortcut: reads flat HIJACKSCOPE_<FIELD> values only; switch to pydantic-settings if nested settings appear
        values = {k[len(PREFIX) :].lower(): v.strip().lower() for k, v in env.items() if k.startswith(PREFIX)}
        try:
            return cls.model_validate({k: v for k, v in values.items() if k in cls.model_fields})
        except ValidationError as e:
            raise ConfigError(f"invalid {PREFIX}* environment variable\n{format_validation_error(e)}") from e
