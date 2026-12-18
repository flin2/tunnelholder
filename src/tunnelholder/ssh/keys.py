"""Authorize and inspect a key on the agent selected by OpenSSH."""

import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .. import output, paths
from ..config.model import Config, Key
from ..config.validate import _SSH_INT_MAX, duration_seconds
from ..errors import ActionFailed, ConfigError, Problem
from ..run import run, ssh_command
from .render import render

if TYPE_CHECKING:
    from ..cli import Context

_QUERY_TIMEOUT = 10
_UNLOCK_TIMEOUT = 120
_NO_IDENTITIES = (
    "The agent lists no identities; an agent locked with ssh-add -x lists none."
)


@dataclass(frozen=True)
class KeyState:
    agent: str | None
    fingerprint: str | None
    loaded: bool
    empty: bool = False


def _key(ctx: "Context") -> tuple[str, Key]:
    name = ctx.args.name
    if name is None:
        if len(ctx.config.keys) != 1:
            raise ConfigError(
                Problem("key-name-required", "Specify the name of a configured key.")
            )
        name = next(iter(ctx.config.keys))
    key = ctx.config.keys.get(name)
    if key is None:
        raise ConfigError(Problem("unknown-key", f"Key {name!r} is not configured."))
    return name, key


def _agent_socket(value: str, env: Mapping[str, str], alias: str) -> str:
    # ssh -G has expanded ~, ${NAME} and % tokens; any other $ stays literal.
    if not value or value == "SSH_AUTH_SOCK":
        variable = "SSH_AUTH_SOCK"
    elif value.startswith("$") and not value.startswith("${"):
        # A whole value $NAME names the variable that holds the socket, as in ssh.
        variable = value[1:]
    else:
        return value
    socket = env.get(variable, "")
    if not socket:
        raise ActionFailed(
            Problem(
                "agent-unset",
                f"No agent is selected for {alias!r}: {variable} is unset or empty.",
                f"Set {variable} to the agent's socket or configure IdentityAgent.",
            )
        )
    return socket


def _selected_socket(config: Config, env: Mapping[str, str], name: str) -> Path:
    destination = min(
        (dest for dest, spec in config.destinations.items() if spec.key == name),
        default=None,
    )
    if destination is None:
        raise ConfigError(Problem("unused-key", f"No destination uses key {name!r}."))
    alias = next(
        alias.name
        for alias in render(config, env)
        if alias.origin.kind == "destination" and alias.origin.name == destination
    )
    argv, _ = ssh_command(["-G", alias], env)
    effective = run(argv, env=env, input="", timeout=_QUERY_TIMEOUT)
    value = next(
        (
            line.removeprefix("identityagent ")
            for line in effective.stdout.splitlines()
            if line.startswith("identityagent ")
        ),
        "",
    )
    if value == "none":
        raise ConfigError(
            Problem(
                "agent-disabled",
                f"IdentityAgent none disables agent authentication for {alias!r}.",
            )
        )
    socket = Path(_agent_socket(value, env, alias)).absolute()
    if paths.test_enabled(env):
        paths._inside_home(socket, paths._home(env))
    return socket


def _socket_env(socket: Path, env: Mapping[str, str]) -> dict[str, str]:
    try:
        available = socket.is_socket()
    except OSError:
        available = False
    if not available:
        raise ActionFailed(
            Problem("agent-unavailable", f"Agent socket is unavailable: {socket}")
        )
    return {**env, "SSH_AUTH_SOCK": str(socket), "SSH_ASKPASS_REQUIRE": "never"}


def _key_file(env: Mapping[str, str], filename: str) -> Path:
    file = Path(filename)
    if paths.test_enabled(env):
        paths._inside_home(file, paths._home(env))
    try:
        available = file.is_file()
    except OSError:
        available = False
    if not available:
        raise ActionFailed(
            Problem("key-unavailable", f"Key file is unavailable: {file}")
        )
    return file


def _fingerprint(public_key: Path, env: Mapping[str, str]) -> str:
    result = run(
        ["ssh-keygen", "-E", "sha256", "-lf", public_key],
        env=env,
        input="",
        timeout=_QUERY_TIMEOUT,
    )
    fields = result.stdout.split(maxsplit=2)
    if len(fields) >= 2 and fields[1].startswith("SHA256:"):
        return fields[1]
    raise ActionFailed(
        Problem("key-fingerprint", f"Cannot identify the key in {public_key}.")
    )


def _identities(env: Mapping[str, str]) -> list[str]:
    result = run(
        ["ssh-add", "-E", "sha256", "-l"],
        env={**env, "LC_ALL": "C"},
        input="",
        timeout=_QUERY_TIMEOUT,
        check=False,
    )
    # OpenSSH also exits 1 when a connected socket cannot answer the query.
    if result.returncode == 1 and "The agent has no identities." in (
        result.stdout.strip(),
        result.stderr.strip(),
    ):
        return []
    if result.returncode != 0:
        raise ActionFailed(
            Problem(
                "agent-unavailable", f"Cannot query agent at {env['SSH_AUTH_SOCK']}."
            )
        )
    return [
        fields[1]
        for fields in (line.split(maxsplit=2) for line in result.stdout.splitlines())
        if len(fields) > 1
    ]


def key_unlock(ctx: "Context") -> None:
    """Load the private key for the requested lifetime using the terminal."""
    name, key = _key(ctx)
    duration = key.lifetime if ctx.args.duration is None else ctx.args.duration
    try:
        valid = duration_seconds(duration) <= _SSH_INT_MAX
    except ValueError:
        valid = False
    if not valid:
        raise ConfigError(
            Problem(
                "invalid-duration",
                f"Invalid key lifetime {duration!r}.",
                "Use a positive integer followed by s, m, h, d or w, "
                f"at most {_SSH_INT_MAX} seconds.",
            )
        )
    if not sys.stdin.isatty():
        raise ConfigError(
            Problem(
                "key-needs-terminal",
                "Unlock the key interactively in a terminal.",
                "th key status works in the background.",
            )
        )
    env = _socket_env(_selected_socket(ctx.config, ctx.env, name), ctx.env)
    file = _key_file(env, key.file)
    _fingerprint(_key_file(env, key.file + ".pub"), env)
    run(
        ["ssh-add", "-t", duration, file],
        env=env,
        timeout=_UNLOCK_TIMEOUT,
        capture=False,
    )
    output.out(f"Key {name!r} authorized for {duration}.")


def key_lock(ctx: "Context") -> dict[str, str]:
    """Remove just the selected key from its agent if it is loaded."""
    name, key = _key(ctx)
    env = _socket_env(_selected_socket(ctx.config, ctx.env, name), ctx.env)
    public_key = _key_file(env, key.file + ".pub")
    file = Path(key.file)
    if paths.test_enabled(ctx.env):
        paths._inside_home(file, paths._home(ctx.env))
    fingerprint = _fingerprint(public_key, env)
    identities = _identities(env)
    if fingerprint in identities:
        # Given the private half's path, ssh-add also removes FILE-cert.pub.
        run(["ssh-add", "-d", file], env=env, input="", timeout=_QUERY_TIMEOUT)
        if not ctx.json:
            output.out(f"Key {name!r} locked.")
    elif not ctx.json:
        output.out(f"Key {name!r} was not loaded.")
        if not identities:
            output.out(_NO_IDENTITIES)
    return {"key": name}


def key_state(
    config: Config, env: Mapping[str, str], name: str, *, partial: bool = False
) -> KeyState:
    """Inspect the public key and the selected agent without prompting."""
    key = config.keys.get(name)
    if key is None:
        raise ConfigError(Problem("unknown-key", f"Key {name!r} is not configured."))
    socket = agent_env = fingerprint = identities = None
    try:
        socket = _selected_socket(config, env, name)
        agent_env = _socket_env(socket, env)
    except (ConfigError, ActionFailed):
        if not partial:
            raise
    try:
        public_key = _key_file(env, key.file + ".pub")
        fingerprint = _fingerprint(public_key, agent_env or env)
        if agent_env is not None:
            identities = _identities(agent_env)
    except ActionFailed:
        if not partial:
            raise
    return KeyState(
        str(socket) if socket is not None else None,
        fingerprint,
        fingerprint is not None and fingerprint in (identities or ()),
        identities == [],
    )


def key_status(ctx: "Context") -> None:
    """Print the selected key's fingerprint and presence in its agent."""
    name, _ = _key(ctx)
    state = key_state(ctx.config, ctx.env, name)
    output.out(f"Agent: {state.agent}")
    output.out(f"Key {name!r}: {state.fingerprint}")
    output.out("Loaded." if state.loaded else "Not loaded.")
    if state.empty:
        output.out(_NO_IDENTITIES)
