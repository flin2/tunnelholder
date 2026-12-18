"""Implement the four configuration commands."""

import json
import os
from importlib.resources import files
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING

from .. import output, paths
from ..errors import ActionFailed, ConfigError, Problem
from ..tunnel import ovpn
from . import schema
from .model import Config

if TYPE_CHECKING:
    from ..cli import Context


def init(ctx: "Context") -> None:
    path = paths.config_path(ctx.env)
    example = files(__package__).joinpath("example.toml").read_bytes()
    try:
        _make_parents(path.parent)
        if os.path.lexists(path):
            raise _already_exists(path)
        with NamedTemporaryFile(dir=path.parent, prefix=".tunnelholder-") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(example)
            stream.flush()
            # Publish the complete file with an exclusive directory entry.
            try:
                os.link(stream.name, path)
            except FileExistsError as error:
                raise _already_exists(path) from error
    except (OSError, ValueError) as error:
        raise _write_failure(path, error) from error
    output.note(f"Created configuration at {path}.")


def _make_parents(directory: Path) -> None:
    for parent in (*reversed(directory.parents), directory):
        if parent.is_dir():
            continue
        try:
            parent.mkdir(mode=0o700)
        except FileExistsError:
            if not parent.is_dir():
                raise
        else:
            parent.chmod(0o700)


def _already_exists(path: Path) -> ActionFailed:
    return ActionFailed(
        Problem(
            schema.CONFIG_EXISTS,
            f"{path}: configuration already exists",
            "Use th config show to inspect the configuration.",
        )
    )


def _write_failure(path: Path, error: Exception) -> ActionFailed:
    reason = getattr(error, "strerror", None) or str(error)
    return ActionFailed(
        Problem(schema.CONFIG_WRITE, f"{path}: cannot create configuration: {reason}")
    )


def check(ctx: "Context") -> dict[str, str]:
    path = paths.config_path(ctx.env)
    for tunnel in ctx.config.tunnels.values():
        if tunnel.kind == "openvpn":
            assert tunnel.config is not None
            ovpn.read_profile(tunnel.config)
    output.note(f"Configuration is valid at {path}.")
    return {"path": str(path)}


def show(ctx: "Context") -> None:
    output.out(_as_toml(ctx.config))


def path(ctx: "Context") -> dict[str, str | bool]:
    config_path = paths.config_path(ctx.env)
    if ctx.json:
        # Path.exists() can hide permission errors as a missing file.
        try:
            config_path.stat()
        except FileNotFoundError:
            exists = False
        except OSError as error:
            reason = error.strerror or str(error)
            message = f"{config_path}: cannot read configuration: {reason}"
            raise ConfigError(Problem(schema.CONFIG_READ, message)) from error
        else:
            exists = True
    else:
        exists = config_path.exists()
        output.out(f"{config_path} ({'exists' if exists else 'missing'})")
    return {"path": str(config_path.absolute()), "exists": exists}


def _toml_value(value: str | bool | int | tuple[str, ...]) -> str:
    if isinstance(value, tuple):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False).replace("\x7f", r"\u007f")


def _as_toml(config: Config) -> str:
    sections = []

    def fields(table: str, record) -> list[str]:
        return [
            f"{field} = {_toml_value(value)}"
            for field in schema.FIELDS_BY_TABLE[table]
            if (value := getattr(record, field)) is not None
        ]

    top = fields("top", config)
    if top:
        sections.append("\n".join(top))
    for table, records in (
        ("holder", config.holders),
        ("tunnel", config.tunnels),
        ("destination", config.destinations),
        ("key", config.keys),
    ):
        for name, record in records.items():
            sections.append("\n".join([f"[{table}.{name}]", *fields(table, record)]))
    sections.append("\n".join(["[ssh]", *fields("ssh", config.ssh)]))
    return "\n\n".join(sections)
