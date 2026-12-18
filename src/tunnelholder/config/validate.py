"""Validate individual fields and relationships between configuration tables."""

import ipaddress
import os
import pwd
import re
import sys
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType

from .. import names, paths
from ..errors import ConfigError, Problem
from . import schema
from .model import SSH, Config, Destination, Holder, Key, Tunnel
from .source import declaration_offsets

_DURATION = re.compile(r"0*([1-9][0-9]*)([smhdw])")
_SIZE = re.compile(r"0*[1-9][0-9]*(?:MiB|GiB)")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_NUMERIC_HOST = re.compile(r"[0-9.]+")
_HTTPS_SERVER = re.compile(
    r"https://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?"
    r"/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*"
)
_DEVICE = re.compile(r"(?:[A-Za-z0-9-]|\{client\}|\{holder\})+")
_SSH_TARGET = re.compile(r"\S+")
_SSH_INT_MAX = 2147483647  # The largest count or seconds value OpenSSH accepts.
_WORD = re.compile(r"[^\s\x00-\x1f\x7f-\x9f]+")
_AGENT = re.compile(r'[^"\x00-\x1f\x7f-\x9f]+')
_NAMED_TABLES = ("holder", "tunnel", "destination", "key")
_TYPE_NAME = {
    str: "a string",
    int: "an integer",
    bool: "a boolean",
    list: "an array of strings",
}


def duration_seconds(duration: str) -> int:
    """Convert a positive whole number of seconds, minutes, hours, days or weeks."""
    match = _DURATION.fullmatch(duration)
    if match is None:
        raise ValueError(f"invalid duration {duration!r}")
    return int(Decimal(match[1])) * _SECONDS[match[2]]


def _expand_path(value: str, env: Mapping[str, str]) -> str:
    if value == "~" or value.startswith("~/"):
        home = env["HOME"] if "HOME" in env else pwd.getpwuid(os.getuid()).pw_dir
        return home if value == "~" else home.rstrip("/") + value[1:]
    return value


def _valid_host(value: str, *, ipv4: bool = True) -> bool:
    if not _HOST.fullmatch(value):
        return False
    if not _NUMERIC_HOST.fullmatch(value):
        return True
    if not ipv4:
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


class _Validation:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.problems: list[tuple[tuple[str, ...], Problem]] = []

    def add(
        self, scope: tuple[str, ...], code: str, message: str, fix: str | None = None
    ) -> None:
        location = ".".join(
            key if re.fullmatch(r"[a-zA-Z0-9_-]+", key) else repr(key) for key in scope
        )
        self.problems.append(
            (scope, Problem(code, f"{self.path}: {location}: {message}", fix))
        )

    def finish(self, source: str) -> None:
        if not self.problems:
            return
        offsets = declaration_offsets(source)

        def offset(entry: tuple[tuple[str, ...], Problem]) -> int:
            scope, _ = entry
            while scope and scope not in offsets:
                scope = scope[:-1]
            return offsets.get(scope, len(source))

        raise ConfigError(problem for _, problem in sorted(self.problems, key=offset))

    def read_fields(
        self,
        table: str,
        scope: tuple[str, ...],
        raw: dict,
        *,
        fields: tuple[str, ...] | None = None,
    ) -> dict:
        rows = schema.FIELDS_BY_TABLE[table]
        if fields is not None:
            rows = {field: rows[field] for field in fields}
        kind = raw.get("kind")
        if table in ("holder", "tunnel") and kind not in rows["kind"].allowed:
            kind = None
        result = {}
        for field, value in raw.items():
            location = (*scope, field)
            row = rows.get(field)
            if row is None:
                if table == "top" and field in (*_NAMED_TABLES, "ssh"):
                    continue
                if table == "top" and (
                    isinstance(value, dict)
                    or isinstance(value, list)
                    and value
                    and isinstance(value[0], dict)
                ):
                    self.add(location, schema.UNKNOWN_TABLE, "unrecognized table")
                else:
                    self.add(location, schema.UNKNOWN_KEY, "unrecognized field")
                continue
            if kind is not None and row.kinds and kind not in row.kinds:
                self.add(
                    location,
                    schema.FIELD_FOR_KIND,
                    f"is unavailable for kind {kind!r}",
                    "Remove this field.",
                )
            elif type(value) is not row.type:
                self.add(
                    location, schema.INVALID_TYPE, f"must be {_TYPE_NAME[row.type]}"
                )
            elif row.allowed and value not in row.allowed:
                choices = ", ".join(repr(choice) for choice in row.allowed)
                self.add(
                    location,
                    schema.INVALID_VALUE,
                    f"must be one of {choices}, got {value!r}",
                )
            elif field == "extra_hosts":
                values = []
                for index, item in enumerate(value, 1):
                    if not isinstance(item, str):
                        self.add(
                            location,
                            schema.INVALID_TYPE,
                            f"item {index} must be a string",
                        )
                    else:
                        values.append(item)
                        if not _valid_host(item):
                            self.add(
                                location,
                                schema.INVALID_HOST,
                                f"item {index} must be a host name or IPv4 address, "
                                f"got {item!r}",
                            )
                result[field] = tuple(values)
            elif field == "password_command":
                if not value:
                    self.add(
                        location,
                        schema.INVALID_VALUE,
                        "must have at least one argument",
                    )
                for index, item in enumerate(value, 1):
                    if not isinstance(item, str):
                        self.add(
                            location,
                            schema.INVALID_TYPE,
                            f"item {index} must be a string",
                        )
                    elif not item or "\0" in item:
                        self.add(
                            location,
                            schema.INVALID_VALUE,
                            f"item {index} must be non-empty and free of NUL",
                        )
                result[field] = tuple(value)
            else:
                self.check_value(location, field, value, kind)
                result[field] = value

        for field, row in rows.items():
            if field in raw or (row.kinds and kind not in row.kinds):
                continue
            if row.required == "yes":
                self.add((*scope, field), schema.MISSING_FIELD, "is required")
            elif row.default is not None and not isinstance(
                row.default, schema.ComputedDefault
            ):
                result[field] = row.default
        return result

    def check_value(
        self, location: tuple[str, ...], field: str, value, kind: str | None
    ) -> None:
        if field in {"start_timeout", "persist", "lifetime"}:
            if not _DURATION.fullmatch(value):
                self.add(
                    location,
                    schema.INVALID_DURATION,
                    "must be a positive integer followed by s, m, h, d or w",
                )
            elif duration_seconds(value) > _SSH_INT_MAX:
                self.add(
                    location,
                    schema.INVALID_DURATION,
                    f"must be at most {_SSH_INT_MAX} seconds, OpenSSH's limit, "
                    f"got {value!r}",
                    "Use a shorter duration, such as 24855d or less.",
                )
        elif field in {"memory", "disk"}:
            if not _SIZE.fullmatch(value):
                self.add(
                    location,
                    schema.INVALID_SIZE,
                    "must be a positive integer followed by MiB or GiB",
                )
        elif field in {"ssh_port", "port", "udp_port"} and not 1 <= value <= 65535:
            self.add(location, schema.INVALID_PORT, "must be from 1 to 65535")
        elif field == "cpus" and value < 1:
            self.add(location, schema.INVALID_VALUE, "must be at least 1")
        elif (
            field in {"alive_interval", "alive_count"}
            and not 0 <= value <= _SSH_INT_MAX
        ):
            self.add(
                location, schema.INVALID_VALUE, f"must be from 0 to {_SSH_INT_MAX}"
            )
        elif field == "ssh" and not _SSH_TARGET.fullmatch(value):
            self.add(
                location,
                schema.INVALID_VALUE,
                f"must be one SSH alias or user@host without spaces, got {value!r}",
                'Write only the target, such as ssh = "office" or '
                'ssh = "alice@office.example.org".',
            )
        elif field == "ssh" and value[:6].casefold() == "ssh://":
            self.add(
                location,
                schema.INVALID_VALUE,
                f"must be an SSH alias or user@host, not a URI, got {value!r}",
                'Write the target without ssh://, such as ssh = "office".',
            )
        elif field == "ssh" and value.rpartition("@")[2].casefold() == "none":
            self.add(
                location,
                schema.INVALID_VALUE,
                "cannot name the host 'none', which OpenSSH reads as no jump",
                "Use another alias for this host.",
            )
        elif field == "ssh" and any(character in value for character in ":,"):
            self.add(
                location,
                schema.INVALID_VALUE,
                f"must be one SSH alias or user@host without a port or a comma, "
                f"got {value!r}",
                "Define a Host with its Port in your own SSH configuration and "
                'write that alias, such as ssh = "office-vm".',
            )
        elif field in {"file", "config"} and not (
            value == "~" or value.startswith(("/", "~/"))
        ):
            example = "~/.ssh/id_ed25519" if field == "file" else "~/vpn/office.ovpn"
            self.add(
                location,
                schema.INVALID_VALUE,
                f"must be an absolute path or start with ~/, got {value!r}",
                f'Write the full path, such as {field} = "{example}".',
            )
        elif field in {"user", "client_version"} and not _WORD.fullmatch(value):
            message = "must be non-empty, without spaces or control characters"
            if field != "user" or kind != "openvpn":
                message += f", got {value!r}"
            self.add(
                location,
                schema.INVALID_VALUE,
                message,
                f"Correct {field} or remove it.",
            )
        elif field == "identity_agent" and not _AGENT.fullmatch(value):
            self.add(
                location,
                schema.INVALID_VALUE,
                f"must be non-empty, without control characters or '\"', got {value!r}",
                "Write the agent socket's path or remove identity_agent.",
            )
        elif field == "host" and not _valid_host(value):
            self.add(
                location,
                schema.INVALID_HOST,
                f"must be a host name or IPv4 address, got {value!r}",
            )
        elif (
            field == "server"
            and kind == "anyconnect"
            and not _valid_host(value, ipv4=False)
        ):
            url = _HTTPS_SERVER.fullmatch(value)
            if (
                url is None
                or not _valid_host(url[1])
                or (url[2] and not 1 <= int(url[2]) <= 65535)
            ):
                self.add(
                    location,
                    schema.INVALID_SERVER,
                    "must be a host name or an HTTPS URL with a path",
                )
        elif (
            field == "server"
            and kind == "globalprotect"
            and not _valid_host(value, ipv4=False)
        ):
            self.add(location, schema.INVALID_SERVER, "must be a host name")
        elif field == "device" and not _DEVICE.fullmatch(value):
            self.add(
                location,
                schema.INVALID_DEVICE,
                "must use only letters, digits, hyphens, {client} and {holder}",
            )
        elif field == "interface":
            for problem in names.interface_problems(value):
                self.add(location, schema.INVALID_INTERFACE, problem)

    def read_table(self, table: str, raw) -> dict:
        if not isinstance(raw, dict):
            self.add((table,), schema.INVALID_TYPE, "must be a table")
            return {}
        return raw

    def read_named(self, table: str, raw) -> dict[str, dict]:
        records = {}
        for name, values in self.read_table(table, raw).items():
            scope = (table, name)
            for problem in names.name_problems(table, name):
                self.add(scope, schema.INVALID_NAME, problem)
            if table == "holder" and name in ("direct", "none"):
                self.add(
                    scope,
                    schema.INVALID_NAME,
                    f"holder name {name!r} is reserved",
                    "Rename this holder.",
                )
            if isinstance(values, dict):
                records[name] = self.read_fields(table, scope, values)
            else:
                self.add(scope, schema.INVALID_TYPE, "must be a table")
        return records

    def reference(
        self,
        scope: tuple[str, ...],
        name: str | None,
        table: dict,
        kind: str,
        code: str,
    ) -> None:
        if name is not None and name not in table:
            self.add(scope, code, f"names the missing {kind} {name!r}")

    def default_holder(self, raw: dict, top: dict, holders: dict) -> str | None:
        default_holder = top.get("default_holder")
        if "default_holder" in raw:
            self.reference(
                ("default_holder",),
                default_holder,
                holders,
                "holder",
                schema.MISSING_HOLDER,
            )
        elif len(holders) == 1:
            return next(iter(holders))
        elif len(holders) > 1:
            self.add(
                ("default_holder",),
                schema.MISSING_DEFAULT_HOLDER,
                "is required when more than one holder is defined",
                "Set default_holder to the name of a holder.",
            )
        return default_holder

    def destinations(
        self,
        raw,
        destinations: dict,
        holders: dict,
        tunnels: dict,
        keys: dict,
        ssh: dict,
        default_holder: str | None,
    ) -> None:
        for name, destination in destinations.items():
            scope = ("destination", name)
            declared = raw[name]
            tunnel = destination.get("tunnel")
            self.reference(
                (*scope, "tunnel"), tunnel, tunnels, "tunnel", schema.MISSING_TUNNEL
            )
            self.reference(
                (*scope, "key"), destination.get("key"), keys, "key", schema.MISSING_KEY
            )

            if "routes" in declared:
                if "routes" in destination:
                    destination["routes"] = self.read_routes(
                        (*scope, "routes"), destination["routes"], holders
                    )
            elif "tunnel" not in declared:
                destination["routes"] = ("direct",)
            elif tunnel is not None:
                if default_holder in holders:
                    destination["routes"] = (default_holder,)
                elif not holders:
                    self.add(
                        (*scope, "routes"),
                        schema.MISSING_DEFAULT_HOLDER,
                        "a tunnel destination needs a holder when routes are omitted",
                        "Define a holder or set routes explicitly.",
                    )

            if "persist" not in declared and "persist" in ssh:
                destination["persist"] = ssh["persist"]

    def read_routes(
        self, scope: tuple[str, ...], routes: list, holders: dict
    ) -> tuple[str, ...]:
        if not routes:
            self.add(
                scope,
                schema.INVALID_VALUE,
                "must name at least one route",
                'Name "direct" or a holder, or remove routes to use the default.',
            )
        valid = []
        for index, route in enumerate(routes, 1):
            if not isinstance(route, str):
                self.add(scope, schema.INVALID_TYPE, f"item {index} must be a string")
                continue
            if route != "direct":
                self.reference(scope, route, holders, "holder", schema.MISSING_HOLDER)
            valid.append(route)
        return tuple(valid)

    def lima_ports(self, holders: dict) -> None:
        used = {}
        for name, holder in holders.items():
            port = holder.get("ssh_port")
            if holder.get("kind") != "lima" or port is None or not 1 <= port <= 65535:
                continue
            if port in used:
                self.add(
                    ("holder", name, "ssh_port"),
                    schema.DUPLICATE_SSH_PORT,
                    f"port {port} is also used by Lima holder {used[port]!r}",
                    "Choose a different ssh_port.",
                )
            else:
                used[port] = name

    def aliases(self, destinations: dict, holders: dict) -> None:
        routes = {
            name: fields.get("routes", ()) for name, fields in destinations.items()
        }
        kinds = {
            name: holder["kind"] for name, holder in holders.items() if "kind" in holder
        }
        aliases, collisions = names.ssh_aliases(routes, kinds)
        ambiguous = set()
        for collision in collisions:
            first, second = collision.first, collision.second
            ambiguous.add(first.name.casefold())
            origin = second.origin
            scope = (
                ("holder", origin.name)
                if origin.kind == "lima"
                else ("destination", origin.name, "routes")
            )
            self.add(
                scope,
                schema.ALIAS_COLLISION,
                f"SSH alias {second.name!r} is generated by "
                f"{first.origin} and {origin}",
                "Rename one origin or change its routes.",
            )

        generated = {
            alias.name.casefold(): alias
            for alias in aliases
            if alias.name.casefold() not in ambiguous
        }
        jumps = {}
        for name, holder in holders.items():
            target = holder.get("ssh")
            if (
                holder.get("kind") != "ssh"
                or target is None
                or not _SSH_TARGET.fullmatch(target)
            ):
                continue
            # OpenSSH matches Host against the part after the login user.
            alias = generated.get(target.rpartition("@")[2].casefold())
            if alias is None:
                continue
            if target != alias.name:
                # Another login or spelling would share the alias's socket or miss it.
                self.add(
                    ("holder", name, "ssh"),
                    schema.INVALID_VALUE,
                    f"must name the generated alias {alias.name!r} alone, "
                    f"got {target!r}",
                    f'Write ssh = "{alias.name}"; the login user comes from '
                    f"{alias.origin}.",
                )
            elif alias.origin.route in holders and alias.origin.route != "direct":
                jumps[name] = alias.origin.route
        self.holder_cycles(jumps)

    def holder_cycles(self, jumps: dict[str, str]) -> None:
        visited = set()
        for start in jumps:
            chain = {}
            holder = start
            while holder in jumps and holder not in visited:
                visited.add(holder)
                chain[holder] = len(chain)
                holder = jumps[holder]
            if holder in chain:
                cycle = list(chain)[chain[holder] :] + [holder]
                self.add(
                    ("holder", holder, "ssh"),
                    schema.HOLDER_CYCLE,
                    f"generated SSH aliases form a holder cycle: {' -> '.join(cycle)}",
                    "Use an SSH target outside this cycle.",
                )

    def tailnets(self, destinations: dict, holders: dict, tunnels: dict) -> None:
        expected: dict[str, dict[str, str]] = {}
        for name, destination in destinations.items():
            tunnel = destination.get("tunnel")
            if tunnels.get(tunnel, {}).get("kind") != "tailscale":
                continue
            for route in destination.get("routes", ()):
                if route in holders and route != "direct":
                    expected.setdefault(route, {}).setdefault(tunnel, name)
        for holder, tunnel_destinations in expected.items():
            if len(tunnel_destinations) > 1:
                conflicts = ", ".join(repr(tunnel) for tunnel in tunnel_destinations)
                second = list(tunnel_destinations.values())[1]
                self.add(
                    ("destination", second, "routes"),
                    schema.MULTIPLE_TAILNETS,
                    f"holder {holder!r} is expected to run multiple tailscale tunnels: "
                    f"{conflicts}",
                    "Route these tunnels through different holders.",
                )

    def socket_path(self, env: Mapping[str, str]) -> None:
        socket = (paths.ssh_control_dir(env) / ("0" * 12)).absolute()
        limit = paths.SOCKET_PATH_MAX
        length = paths.control_socket_bytes(socket)
        if length > limit:
            self.add(
                ("ssh",),
                schema.SOCKET_PATH_TOO_LONG,
                f"control socket {str(socket)!r} with its temporary suffix "
                f"needs {length} bytes; system limit is {limit}",
                "Use a shorter HOME path for SSH control sockets.",
            )


def validate(raw: dict, path: Path, env: Mapping[str, str], source: str) -> Config:
    validation = _Validation(path)
    top = validation.read_fields("top", (), raw)
    tables = {
        table: validation.read_named(table, raw.get(table, {}))
        for table in _NAMED_TABLES
    }
    holders, tunnels, destinations, keys = (tables[table] for table in _NAMED_TABLES)
    ssh = validation.read_fields(
        "ssh", ("ssh",), validation.read_table("ssh", raw.get("ssh", {}))
    )

    default_holder = validation.default_holder(raw, top, holders)
    validation.destinations(
        raw.get("destination", {}),
        destinations,
        holders,
        tunnels,
        keys,
        ssh,
        default_holder,
    )
    validation.lima_ports(holders)
    if not sys.platform.startswith("linux"):
        for name, holder in holders.items():
            if holder.get("kind") == "local" and holder.get("vpn_mode") == "namespace":
                validation.add(
                    ("holder", name, "vpn_mode"),
                    schema.INVALID_VALUE,
                    'must be "system" on a client that is not Linux',
                    'Set vpn_mode = "system", or use an ssh holder for namespace mode.',
                )
    validation.aliases(destinations, holders)
    validation.tailnets(destinations, holders, tunnels)
    validation.socket_path(env)
    validation.finish(source)

    for name, tunnel in tunnels.items():
        if tunnel["kind"] in schema.VPN_KINDS:
            tunnel["interface"] = names.interface_name(name, tunnel.get("interface"))
        if "config" in tunnel:
            tunnel["config"] = _expand_path(tunnel["config"], env)
    for key in keys.values():
        key["file"] = _expand_path(key["file"], env)

    return Config(
        default_holder=default_holder,
        holders=MappingProxyType(
            {name: Holder(**values) for name, values in holders.items()}
        ),
        tunnels=MappingProxyType(
            {name: Tunnel(**values) for name, values in tunnels.items()}
        ),
        destinations=MappingProxyType(
            {name: Destination(**values) for name, values in destinations.items()}
        ),
        keys=MappingProxyType({name: Key(**values) for name, values in keys.items()}),
        ssh=SSH(**ssh),
    )
