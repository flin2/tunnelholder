"""Read and validate a TOML configuration."""

import os
import tomllib
from collections.abc import Mapping
from pathlib import Path

from ..errors import ConfigError, Problem
from . import schema
from .model import Config
from .validate import validate


def load_config(
    path: str | os.PathLike[str], env: Mapping[str, str] | None = None
) -> Config:
    """Load all configuration fields and collect validation problems."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except FileNotFoundError as error:
        raise ConfigError(
            Problem(
                schema.MISSING_CONFIG,
                f"{path}: configuration file is missing",
                "Run th config init.",
            )
        ) from error
    except (OSError, ValueError) as error:
        reason = getattr(error, "strerror", None) or str(error)
        raise ConfigError(
            Problem(schema.CONFIG_READ, f"{path}: cannot read configuration: {reason}")
        ) from error

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        prefix = data[: error.start].decode("utf-8")
        line, column = _end_position(prefix)
        raise ConfigError(
            Problem(
                schema.TOML_SYNTAX,
                f"{path}: invalid UTF-8 (at line {line}, column {column})",
            )
        ) from error

    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        reason = str(error)
        if reason.endswith(" (at end of document)"):
            line, column = _end_position(text)
            reason = reason.replace(
                " (at end of document)", f" (at line {line}, column {column})"
            )
        raise ConfigError(Problem(schema.TOML_SYNTAX, f"{path}: {reason}")) from error

    return validate(document, path, os.environ if env is None else env, text)


def _end_position(text: str) -> tuple[int, int]:
    return text.count("\n") + 1, len(text.rsplit("\n", 1)[-1]) + 1
