"""Register commands, parse arguments, and dispatch handlers."""

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from typing import Any, Literal

from . import __version__, output, paths, run
from .errors import ActionFailed, Problem, TunnelHolderError


@dataclass(frozen=True)
class Positional:
    name: str
    help: str
    nargs: Literal["?", "*"] | None = None


@dataclass(frozen=True)
class Option:
    flag: str
    help: str
    metavar: str | None = None


@dataclass(frozen=True)
class Command:
    group: str | None
    verb: str
    help: str
    handler: str
    label: str
    positionals: tuple[Positional, ...] = ()
    options: tuple[Option, ...] = ()
    loads_config: bool = True
    hidden: bool = False

    @property
    def name(self) -> str:
        return f"{self.group} {self.verb}" if self.group else self.verb


@dataclass
class Context:
    args: argparse.Namespace
    json: bool
    env: Mapping[str, str]
    command: str
    config: Any = None


_GROUP_HELP = {
    "config": "create, validate and print the configuration",
    "holder": "manage a holder VM (Lima)",
    "tunnel": 'bring a tunnel up or down; "up" includes the login',
    "ssh": "generate, install and verify the SSH configuration",
    "key": "unlock, lock and inspect SSH keys",
    "master": "persistent SSH connections",
}
_JSON = Option("--json", "write a JSON result")
_NO_INPUT = Option(
    "--no-input", "fail instead of prompting for a password or passphrase"
)
_ON = Option("--on", "use this holder instead of the configured default", "HOLDER")
_HOLDER = Positional("name", "holder name (defaults to the configured holder)", "?")
_TUNNEL = Positional("name", "tunnel name")
_KEY = Positional("name", "key name", "?")
_ALIASES = Positional("alias", "SSH aliases to manage", "*")
_REQUEST = Positional("id", "tunnel start request ID")

COMMANDS = (
    Command(
        "config",
        "init",
        "create the configuration",
        "tunnelholder.config.commands:init",
        "foundation/config",
        loads_config=False,
    ),
    Command(
        "config",
        "check",
        "validate the configuration",
        "tunnelholder.config.commands:check",
        "foundation/config",
        options=(_JSON,),
    ),
    Command(
        "config",
        "show",
        "print the configuration",
        "tunnelholder.config.commands:show",
        "foundation/config",
    ),
    Command(
        "config",
        "path",
        "print the configuration path",
        "tunnelholder.config.commands:path",
        "foundation/config",
        options=(_JSON,),
        loads_config=False,
    ),
    Command(
        "holder",
        "create",
        "create a holder VM",
        "tunnelholder.holder.commands:create",
        "holders/lima",
        positionals=(_HOLDER,),
    ),
    Command(
        "holder",
        "start",
        "start a holder VM",
        "tunnelholder.holder.commands:start",
        "holders/lima",
        positionals=(_HOLDER,),
        options=(_JSON,),
    ),
    Command(
        "holder",
        "stop",
        "stop a holder VM",
        "tunnelholder.holder.commands:stop",
        "holders/lima",
        positionals=(_HOLDER,),
        options=(_JSON,),
    ),
    Command(
        "holder",
        "restart",
        "restart a holder VM",
        "tunnelholder.holder.commands:restart",
        "holders/lima",
        positionals=(_HOLDER,),
    ),
    Command(
        "holder",
        "status",
        "show holder VM status",
        "tunnelholder.holder.commands:status",
        "holders/lima",
        positionals=(_HOLDER,),
    ),
    Command(
        "holder",
        "delete",
        "delete a holder VM and its pinned host key, after confirmation",
        "tunnelholder.holder.commands:delete",
        "holders/lima",
        positionals=(Positional("name", "holder name"),),
        options=(Option("--yes", "confirm deletion without prompting"),),
    ),
    Command(
        "holder",
        "provision",
        "install the package and Tailscale on a holder",
        "tunnelholder.holder.commands:provision",
        "holders/provision",
        positionals=(_HOLDER,),
    ),
    Command(
        "holder",
        "update",
        "update the package and Tailscale on a holder",
        "tunnelholder.holder.commands:update",
        "holders/tailnet",
        positionals=(_HOLDER,),
    ),
    Command(
        "tunnel",
        "up",
        "bring a tunnel up, including the login",
        "tunnelholder.tunnel.commands:up",
        "tunnels/openconnect",
        positionals=(_TUNNEL,),
        options=(
            _ON,
            Option(
                "--replace", "replace a running tunnel after the new login succeeds"
            ),
            _JSON,
            _NO_INPUT,
        ),
    ),
    Command(
        "tunnel",
        "down",
        "bring a tunnel down",
        "tunnelholder.tunnel.commands:down",
        "tunnels/openconnect",
        positionals=(_TUNNEL,),
        options=(_ON, _JSON, _NO_INPUT),
    ),
    Command(
        "tunnel",
        "status",
        "show tunnel status",
        "tunnelholder.tunnel.commands:status",
        "tunnels/openconnect",
        positionals=(Positional("name", "tunnel name to inspect", "?"),),
        options=(Option("--on", "inspect only this holder", "HOLDER"),),
    ),
    Command(
        "ssh",
        "show",
        "print the generated SSH configuration",
        "tunnelholder.ssh.commands:ssh_show",
        "ssh/render",
    ),
    Command(
        "ssh",
        "install",
        "generate and install the SSH configuration",
        "tunnelholder.ssh.commands:ssh_install",
        "ssh/install",
        options=(Option("--dry-run", "show the changes without applying them"),),
    ),
    Command(
        "ssh",
        "remove",
        "remove the installed SSH configuration",
        "tunnelholder.ssh.commands:ssh_remove",
        "ssh/install",
        loads_config=False,
    ),
    Command(
        "ssh",
        "check",
        "verify the SSH configuration",
        "tunnelholder.ssh.commands:ssh_check",
        "ssh/check",
    ),
    Command(
        "key",
        "unlock",
        "unlock an SSH key",
        "tunnelholder.ssh.commands:key_unlock",
        "ssh/keys",
        positionals=(_KEY, Positional("duration", "how long to unlock the key", "?")),
    ),
    Command(
        "key",
        "lock",
        "lock an SSH key",
        "tunnelholder.ssh.commands:key_lock",
        "ssh/keys",
        positionals=(_KEY,),
        options=(_JSON,),
    ),
    Command(
        "key",
        "status",
        "show SSH key status",
        "tunnelholder.ssh.commands:key_status",
        "ssh/keys",
        positionals=(_KEY,),
    ),
    Command(
        "master",
        "up",
        "open persistent SSH connections",
        "tunnelholder.ssh.commands:master_up",
        "ssh/masters",
        positionals=(_ALIASES,),
        options=(_JSON, _NO_INPUT),
    ),
    Command(
        "master",
        "down",
        "close persistent SSH connections",
        "tunnelholder.ssh.commands:master_down",
        "ssh/masters",
        positionals=(_ALIASES,),
        options=(_JSON,),
    ),
    Command(
        "master",
        "status",
        "show persistent SSH connection status",
        "tunnelholder.ssh.commands:master_status",
        "ssh/masters",
        positionals=(_ALIASES,),
    ),
    Command(
        None,
        "status",
        "one screen: holders, tunnels, routes, keys",
        "tunnelholder.sight.commands:status",
        "sight/status",
        options=(_JSON,),
    ),
    Command(
        None,
        "check",
        "assert health; exit 1 when something is wrong",
        "tunnelholder.sight.commands:check",
        "sight/check",
        positionals=(Positional("name", "names to check", "*"),),
        options=(Option("--no-login", "skip SSH login checks"), _JSON),
    ),
    Command(
        None,
        "doctor",
        "check required programs and versions, here and on holders",
        "tunnelholder.sight.commands:doctor",
        "sight/doctor",
        options=(_JSON,),
    ),
    Command(
        "agent",
        "hello",
        "report the holder interface version",
        "tunnelholder.holder.interface:hello",
        "tunnels/interface",
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "request",
        "register a tunnel start request",
        "tunnelholder.holder.interface:request",
        "tunnels/interface",
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "report",
        "report holder observations",
        "tunnelholder.holder.interface:report",
        "tunnels/interface",
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "start",
        "start a requested tunnel",
        "tunnelholder.holder.interface:start",
        "tunnels/handoff",
        positionals=(_REQUEST,),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "ready",
        "wait for a start request to pass sudo",
        "tunnelholder.holder.interface:ready",
        "tunnels/handoff",
        positionals=(_REQUEST,),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "feed",
        "send a login result to a start request",
        "tunnelholder.holder.interface:feed",
        "tunnels/handoff",
        positionals=(_REQUEST,),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "stop",
        "stop a tunnel",
        "tunnelholder.holder.interface:stop",
        "tunnels/openconnect",
        positionals=(_TUNNEL, Positional("kind", "tunnel kind")),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "namespace",
        "run a namespace-mode VPN helper",
        "tunnelholder.tunnel.netns:agent_namespace",
        "rootless/namespace",
        positionals=(_TUNNEL, Positional("address", "IPv4 address to route", "*")),
        options=(
            Option("--device", "tun device name", "DEVICE"),
            Option("--ready", "absolute path of the ready file", "FILE"),
        ),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "relay",
        "carry an SSH connection through a namespace-mode VPN",
        "tunnelholder.tunnel.relay:agent_relay",
        "rootless/relay",
        positionals=(
            Positional("tunnel", "tunnel name"),
            Positional("host", "host carried by the tunnel"),
            Positional("port", "destination port"),
        ),
        options=(Option("--holder", "holder name for diagnostics", "HOLDER"),),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "namespace-openvpn",
        "run a namespace-mode OpenVPN helper",
        "tunnelholder.tunnel.ovpn_netns:agent_namespace_openvpn",
        "openvpn/helper",
        positionals=(_TUNNEL,),
        options=(Option("--ready", "absolute path of the ready file", "FILE"),),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "credentials",
        "relay one OpenVPN credential exchange",
        "tunnelholder.tunnel.answer:agent_credentials",
        "openvpn/answer",
        positionals=(_TUNNEL,),
        options=(Option("--request", "tunnel start request ID", "ID"),),
        loads_config=False,
        hidden=True,
    ),
    Command(
        "agent",
        "answer",
        "answer OpenVPN credential questions",
        "tunnelholder.tunnel.answer:agent_answer",
        "openvpn/answer",
        positionals=(_TUNNEL,),
        options=(Option("--holder", "holder name", "HOLDER"),),
        hidden=True,
    ),
)


class _UsageError(TunnelHolderError):
    exit_code = 2

    def __init__(self, parser: "_Parser", message: str) -> None:
        super().__init__(Problem("usage", message))
        self.parser = parser
        self.json = False


class _Parser(argparse.ArgumentParser):
    command: Command | None = None
    public_help: "_Parser | None" = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs, allow_abbrev=False)

    def format_help(self) -> str:
        if self.public_help is not None:
            return self.public_help.format_help()
        return super().format_help()

    def _check_value(self, action, value):
        if (
            isinstance(action, argparse._SubParsersAction)
            and value not in action.choices
        ):
            # Usage already lists the public choices.
            raise argparse.ArgumentError(action, f"invalid choice: {value!r}")
        super()._check_value(action, value)

    def error(self, message: str) -> None:
        raise _UsageError(self, message)

    def parse_known_args(self, args=None, namespace=None):
        try:
            return super().parse_known_args(args, namespace)
        except _UsageError as failure:
            if failure.parser is self and self.command is not None:
                tokens = list(sys.argv[1:] if args is None else args)
                if "--" in tokens:
                    tokens = tokens[: tokens.index("--")]
                failure.json = "--json" in tokens and any(
                    option.flag == "--json" for option in self.command.options
                )
            raise


def _metavar(names: Sequence[str]) -> str:
    return "{" + ",".join(names) + "}" if names else "COMMAND"


def build_parser(commands: Sequence[Command]) -> _Parser:
    parser = _Parser(prog="th")
    parser.add_argument(
        "--version", action="version", version=f"tunnelholder {__version__}"
    )
    visible = list(
        dict.fromkeys(
            entry.group or entry.verb for entry in commands if not entry.hidden
        )
    )
    root = parser.add_subparsers(
        required=True, metavar=_metavar(visible), title="commands"
    )
    groups = {}
    for entry in commands:
        subparsers = root
        if entry.group is not None:
            if entry.group not in groups:
                verbs = [
                    command.verb
                    for command in commands
                    if command.group == entry.group and not command.hidden
                ]
                group_help = _GROUP_HELP.get(entry.group)
                help_args = {"help": group_help} if verbs and group_help else {}
                group = root.add_parser(
                    entry.group, description=group_help, **help_args
                )
                if not verbs:
                    group.public_help = parser
                groups[entry.group] = group.add_subparsers(
                    required=True, metavar=_metavar(verbs), title="commands"
                )
            subparsers = groups[entry.group]

        help_args = {} if entry.hidden else {"help": entry.help}
        leaf = subparsers.add_parser(entry.verb, description=entry.help, **help_args)
        if entry.hidden:
            leaf.public_help = parser
        leaf.command = entry
        leaf.set_defaults(_command_parser=leaf)
        for positional in entry.positionals:
            leaf.add_argument(
                positional.name,
                metavar=positional.name.upper(),
                help=positional.help,
                nargs=positional.nargs,
            )
        for option in entry.options:
            if option.metavar is None:
                leaf.add_argument(option.flag, help=option.help, action="store_true")
            else:
                leaf.add_argument(option.flag, help=option.help, metavar=option.metavar)
    return parser


def _resolve_handler(entry: Command) -> Callable[[Context], dict | None]:
    module_name, function_name = entry.handler.split(":")
    parts = module_name.split(".")
    for length in range(1, len(parts) + 1):
        spec = find_spec(".".join(parts[:length]))
        if spec is None:
            break
        if length < len(parts) and spec.submodule_search_locations is None:
            break
    else:
        handler = getattr(import_module(module_name), function_name, None)
        if callable(handler):
            return handler

    raise ActionFailed(
        Problem("not-implemented", f"not implemented yet ({entry.label})")
    )


def _load_config(path: Path) -> Any:
    from .config.load import load_config

    return load_config(path)


def main(
    argv: Sequence[str] | None = None, *, commands: Sequence[Command] = COMMANDS
) -> int:
    command_name = ""
    json_mode = False
    data = None
    problems: tuple[Problem, ...] = ()
    exit_code = 0
    try:
        parser = build_parser(commands)
        try:
            args, unknown = parser.parse_known_args(argv)
        except SystemExit as result:
            return result.code

        leaf = args._command_parser
        entry = leaf.command
        del args._command_parser
        command_name = entry.name
        json_mode = getattr(args, "json", False) is True
        if unknown:
            leaf.error(f"unrecognized arguments: {' '.join(unknown)}")

        with output.command_output(json_mode):
            if getattr(args, "no_input", False):
                run.no_input()
            paths.check_test_isolation()
            handler = _resolve_handler(entry)
            ctx = Context(
                args=args, json=json_mode, env=os.environ, command=command_name
            )
            if entry.loads_config:
                ctx.config = _load_config(paths.config_path(ctx.env))
            data = handler(ctx)
    except _UsageError as failure:
        if failure.parser.command is not None:
            command_name = failure.parser.command.name
        json_mode = json_mode or failure.json
        failure.parser.print_usage(sys.stderr)
        exit_code, problems = failure.exit_code, failure.problems
    except TunnelHolderError as failure:
        exit_code, problems, data = failure.exit_code, failure.problems, failure.data
    except KeyboardInterrupt:
        exit_code, problems, data = 1, (Problem("interrupted", "interrupted"),), None

    if json_mode:
        output.envelope(command_name, exit_code, data, problems)
    else:
        for problem in problems:
            output.error(problem.message)
            if problem.fix is not None:
                output.note(problem.fix)
    return exit_code
