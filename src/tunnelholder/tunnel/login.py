"""Build login commands and parse their results without evaluating the output."""

import io
import os
import re
import sys
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from importlib.resources import as_file, files
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .. import output, paths
from ..errors import ActionFailed, Problem
from ..run import find_program

MAX_OUTPUT_BYTES = 1024 * 1024
_WANTED = {
    "anyconnect": ("HOST", "COOKIE", "FINGERPRINT"),
    "globalprotect": ("HOST", "USER", "COOKIE", "OS"),
}
_NAME = re.compile(rb"[A-Z_]+")
_UNQUOTED = re.compile(rb"[A-Za-z0-9@%+=:,./_-]*")
_QUOTED = re.compile(rb"'[^'\r\x00]*'")
_GLOBALPROTECT_HOST = re.compile(
    r"https://(?:\[[0-9A-Fa-f:.]+\]|[^\s/@?#:\[\]]+)(?::([0-9]{1,5}))?"
    r"/(?:portal|gateway):[^/]*"
)


@dataclass(frozen=True, repr=False)
class LoginResult:
    """The validated login fields for one VPN kind."""

    kind: str
    values: Mapping[str, str]


def _kind(definition: Mapping[str, Any]) -> str:
    kind = definition.get("kind")
    if kind not in ("anyconnect", "globalprotect"):
        raise ActionFailed(Problem("login-kind", "Login requires a VPN tunnel kind."))
    return kind


def _legacy_config(resources: ExitStack | None) -> Path:
    config = files(__package__).joinpath("openssl-legacy.cnf")
    if isinstance(config, Path):
        return config
    if resources is None:
        raise ActionFailed(
            Problem("legacy-tls", "legacy_tls needs a resource scope in an archive.")
        )
    return resources.enter_context(as_file(config))


def helper_command(
    definition: Mapping[str, Any],
    *,
    env: Mapping[str, str] = os.environ,
    resources: ExitStack | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Return argv and env for a helper to launch with standard input closed.

    For archive installs, keep the supplied resource scope open while it runs.
    """
    kind = _kind(definition)
    child_env = dict(env)
    if paths.test_enabled() and not paths.test_enabled(child_env):
        child_env.update(paths.switch_env())
    local_bin = paths._home(child_env) / ".local" / "bin"
    child_env["PATH"] = os.pathsep.join((str(local_bin), *os.get_exec_path(child_env)))
    child_env.pop("OPENSSL_CONF", None)
    child_env["PYTHONIOENCODING"] = "utf-8"
    if sys.platform.startswith("linux"):
        child_env["QT_XCB_GL_INTEGRATION"] = "xcb_glx"

    server = definition["server"]
    if kind == "anyconnect":
        program = "openconnect-sso"
        args = ["-s", server, "-l", "WARNING", "--authenticate", "shell"]
        child_env["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
        child_env["PYTHONWARNINGS"] = "ignore::UserWarning"
        # A private configuration keeps out a profile saved by a standalone login.
        # Its own openconnect-sso directory ends the search before XDG_CONFIG_DIRS.
        config_home = paths.state_dir(child_env) / "helper-config"
        for directory in (config_home.parent, config_home, config_home / program):
            paths.private_dir(directory)
        child_env["XDG_CONFIG_HOME"] = str(config_home)
    else:
        program = "gp-saml-gui"
        entry = definition["entry"]
        client_os = definition["client_os"].capitalize()
        args = ["--no-cookies", f"--{entry}", "--clientos", client_os, server]
        if definition.get("legacy_tls"):
            child_env["OPENSSL_CONF"] = str(_legacy_config(resources))
        if sys.platform == "darwin":
            argv = [sys.executable, "-m", "tunnelholder.tunnel.macos_login", *args]
            return argv, child_env

    executable = find_program(
        program, before_path=(local_bin, "/usr/local/bin"), env=env
    )
    if executable is None:
        raise ActionFailed(
            Problem(
                "missing-program",
                f"Program {program!r} was not found.",
                "Run th doctor.",
            )
        )
    return [executable, *args], child_env


def _invalid(field: str, reason: str) -> ActionFailed:
    return ActionFailed(Problem("login-result", f"Login result {field} {reason}."))


def parse(
    raw: bytes | str,
    definition: Mapping[str, Any],
    *,
    note: Callable[[str], None] = output.note,
) -> LoginResult:
    """Validate helper output or a canonical result with secret-free messages."""
    kind = _kind(definition)
    wanted = _WANTED[kind]
    if len(raw) > MAX_OUTPUT_BYTES:
        raise _invalid("output", "exceeds 1 MiB")
    if isinstance(raw, str):
        try:
            raw = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise _invalid("output", "is not valid UTF-8") from None
        if len(raw) > MAX_OUTPUT_BYTES:
            raise _invalid("output", "exceeds 1 MiB")

    values: dict[str, str] = {}
    skipped = 0
    for line in io.BytesIO(raw):
        name, equals, value = line.removesuffix(b"\n").partition(b"=")
        if not equals or not _NAME.fullmatch(name):
            skipped += 1
            continue
        field = name.decode("ascii")
        if field not in wanted:
            continue
        if field in values:
            raise _invalid(field, "occurs more than once")

        if _QUOTED.fullmatch(value):
            value = value[1:-1]
        elif not _UNQUOTED.fullmatch(value):
            raise _invalid(field, "has invalid characters or quoting")
        if not value:
            raise _invalid(field, "is empty")
        try:
            values[field] = value.decode("utf-8")
        except UnicodeDecodeError:
            raise _invalid(field, "is not valid UTF-8") from None

    if skipped:
        note(f"Skipped {skipped} line(s) in the login result.")
    for field in wanted:
        if field not in values:
            raise _invalid(field, "is missing")

    host = values["HOST"]
    if kind == "globalprotect":
        match = _GLOBALPROTECT_HOST.fullmatch(host)
        if not match or (match[1] and not 1 <= int(match[1]) <= 65535):
            raise _invalid(
                "HOST", "must be an HTTPS host with a portal or gateway group"
            )
        user = definition.get("user")
        if user is not None and user != values["USER"]:
            note("warning: GlobalProtect USER differs from the configured user.")
    elif host.startswith("-"):
        # OpenConnect takes HOST as a positional argument after all its options.
        raise _invalid("HOST", "must not start with a hyphen")
    return LoginResult(kind, MappingProxyType(values))


def canonical(result: LoginResult) -> bytes:
    """Serialize just the wanted fields, in order, within the parser's size limit."""
    lines = []
    for field in _WANTED[result.kind]:
        value = result.values[field].encode("utf-8")
        if not _UNQUOTED.fullmatch(value):
            value = b"'" + value + b"'"
        lines.append(field.encode("ascii") + b"=" + value)
    return b"\n".join(lines)


def openconnect_args(
    result: LoginResult, definition: Mapping[str, Any]
) -> tuple[list[str], str, str]:
    """Return provider options, the final host argument, and the stdin cookie."""
    kind = _kind(definition)
    if kind != result.kind:
        raise _invalid("kind", "differs from the tunnel kind")
    values = result.values
    host = values["HOST"]
    if kind == "anyconnect":
        args = [
            "--cookie-on-stdin",
            "--protocol=anyconnect",
            "--servercert",
            values["FINGERPRINT"],
        ]
        if (version := definition.get("client_version")) is not None:
            args += [
                "--useragent",
                f"AnyConnect Linux_64 {version}",
                "--version-string",
                version,
            ]
    else:
        host, group = host.rsplit("/", 1)
        args = [
            "--passwd-on-stdin",
            "--protocol=gp",
            "--user",
            values["USER"],
            "--os",
            values["OS"],
            "--usergroup",
            group,
        ]
    return args, host, values["COOKIE"]


def openssl_prefix(
    definition: Mapping[str, Any],
    version: str,
    *,
    resources: ExitStack | None = None,
) -> list[str]:
    """Return the optional assignment after sudo -n for this OpenConnect build.

    For archive installs, keep the supplied resource scope open while it runs.
    """
    if (
        definition.get("kind") == "globalprotect"
        and definition.get("legacy_tls")
        and any(line.startswith("Using OpenSSL ") for line in version.split("\n"))
    ):
        return [f"OPENSSL_CONF={_legacy_config(resources)}"]
    return []
