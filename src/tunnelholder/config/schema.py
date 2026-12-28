"""The configuration fields and stable problem codes."""

from dataclasses import dataclass
from enum import Enum
from typing import Literal


class ComputedDefault(Enum):
    ONLY_HOLDER = "the only holder"
    INTERFACE = "th-NAME"
    ROUTES = "see OP-5"
    SSH_PERSIST = "from [ssh]"


@dataclass(frozen=True)
class Field:
    """A TOML field with its type, applicability, default and allowed choices."""

    table: Literal["top", "holder", "tunnel", "destination", "key", "ssh"]
    field: str
    type: type
    meaning: str
    kinds: tuple[str, ...] = ()
    required: str = "no"
    default: str | int | bool | tuple[str, ...] | ComputedDefault | None = None
    allowed: tuple[str, ...] = ()


OPENCONNECT_KINDS = ("anyconnect", "globalprotect")
VPN_KINDS = (*OPENCONNECT_KINDS, "openvpn")

FIELDS = (
    Field(
        "top",
        "default_holder",
        str,
        "Holder used when `--on` is absent",
        required="when more than one holder",
        default=ComputedDefault.ONLY_HOLDER,
    ),
    Field(
        "holder",
        "kind",
        str,
        "`lima`, `ssh` or `local`",
        required="yes",
        allowed=("lima", "ssh", "local"),
    ),
    Field("holder", "cpus", int, "Guest size", ("lima",), default=1),
    Field("holder", "memory", str, "Guest size", ("lima",), default="1GiB"),
    Field("holder", "disk", str, "Guest size", ("lima",), default="4GiB"),
    Field(
        "holder",
        "ssh_port",
        int,
        "Loopback port for management SSH; unique among Lima holders",
        ("lima",),
        default=2223,
    ),
    Field(
        "holder",
        "network",
        str,
        '`"user"` or `"vz-nat"`',
        ("lima",),
        default="user",
        allowed=("user", "vz-nat"),
    ),
    Field(
        "holder",
        "start_timeout",
        str,
        "How long `start` waits",
        ("lima",),
        default="90s",
    ),
    Field(
        "holder",
        "ssh",
        str,
        "An SSH alias or `user@host` that reaches the machine",
        ("ssh",),
        required="yes",
    ),
    Field(
        "holder",
        "vpn_mode",
        str,
        "Run VPN tunnels in system or namespace mode",
        ("lima", "ssh", "local"),
        default="system",
        allowed=("system", "namespace"),
    ),
    Field(
        "tunnel",
        "kind",
        str,
        "`anyconnect`, `globalprotect`, `openvpn` or `tailscale`",
        required="yes",
        allowed=(*VPN_KINDS, "tailscale"),
    ),
    Field(
        "tunnel",
        "server",
        str,
        "Host name, or an `https` address with a group path for AnyConnect",
        OPENCONNECT_KINDS,
        required="yes",
    ),
    Field(
        "tunnel",
        "user",
        str,
        "For GlobalProtect, the account expected to log in. A different one is a "
        "warning. For OpenVPN, the username sent, asked for in the terminal "
        "when absent",
        ("globalprotect", "openvpn"),
    ),
    Field(
        "tunnel",
        "config",
        str,
        "Path to the .ovpn file on the client",
        ("openvpn",),
        required="yes",
    ),
    Field(
        "tunnel",
        "password_command",
        list,
        "Command run on the client without a shell. The first line of its output "
        "is the password",
        ("openvpn",),
    ),
    Field(
        "tunnel",
        "credentials",
        str,
        'Where the password stays between authentications. With "client", the holder '
        'keeps none and a helper on the client answers. With "holder", OpenVPN on the '
        "holder keeps it while the tunnel runs",
        ("openvpn",),
        default="client",
        allowed=("client", "holder"),
    ),
    Field(
        "tunnel",
        "interface",
        str,
        "At most 15 characters",
        VPN_KINDS,
        default=ComputedDefault.INTERFACE,
    ),
    Field(
        "tunnel",
        "extra_hosts",
        list,
        "Routed hosts that are not destinations",
        VPN_KINDS,
        default=(),
    ),
    Field(
        "tunnel", "client_version", str, "Client version to present", ("anyconnect",)
    ),
    Field(
        "tunnel",
        "entry",
        str,
        '`"portal"` or `"gateway"`',
        ("globalprotect",),
        default="portal",
        allowed=("portal", "gateway"),
    ),
    Field(
        "tunnel",
        "client_os",
        str,
        '`"linux"`, `"windows"` or `"mac"`',
        ("globalprotect",),
        default="linux",
        allowed=("linux", "windows", "mac"),
    ),
    Field(
        "tunnel",
        "legacy_tls",
        bool,
        "Allow legacy TLS renegotiation for this tunnel's processes",
        ("globalprotect",),
        default=False,
    ),
    Field(
        "tunnel",
        "device",
        str,
        "Device name at enrollment",
        ("tailscale",),
        default="{client}-{holder}",
    ),
    Field(
        "tunnel",
        "udp_port",
        int,
        "Tailscale's UDP port in a Lima guest",
        ("tailscale",),
        default=41641,
    ),
    Field("destination", "host", str, "Host name or IPv4 address", required="yes"),
    Field("destination", "user", str, "Login user and port"),
    Field("destination", "port", int, "Login user and port", default=22),
    Field("destination", "tunnel", str, "The tunnel that carries it"),
    Field(
        "destination",
        "routes",
        list,
        '`"direct"` and holder names',
        default=ComputedDefault.ROUTES,
    ),
    Field("destination", "key", str, "A `[key.NAME]`"),
    Field(
        "destination",
        "master",
        bool,
        "Opened by `th master up` without arguments",
        default=False,
    ),
    Field(
        "destination",
        "optional",
        bool,
        "Warn in `th check` when this server is unreachable, without failing",
        default=False,
    ),
    Field(
        "destination",
        "persist",
        str,
        "How long an idle shared connection stays",
        default=ComputedDefault.SSH_PERSIST,
    ),
    Field(
        "key",
        "file",
        str,
        "The private key's path; the public half is that path with `.pub`",
        required="yes",
    ),
    Field("key", "lifetime", str, "How long `unlock` authorizes it", default="7d"),
    Field("ssh", "persist", str, "Default for destinations", default="12h"),
    Field("ssh", "alive_interval", int, "Keep-alive settings", default=60),
    Field("ssh", "alive_count", int, "Keep-alive settings", default=10),
    Field("ssh", "identity_agent", str, "Agent socket for keyed destinations"),
)

FIELDS_BY_TABLE = {
    table: {row.field: row for row in FIELDS if row.table == table}
    for table in dict.fromkeys(row.table for row in FIELDS)
}

MISSING_CONFIG = "missing-config"  # The configuration file does not exist.
TOML_SYNTAX = "toml-syntax"  # The file is not valid TOML.
CONFIG_READ = "config-read"  # The configuration file could not be read.
CONFIG_WRITE = "config-write"  # The example could not be written.
CONFIG_EXISTS = "config-exists"  # Initialization found an existing path.
UNKNOWN_TABLE = "unknown-table"  # A top-level table is unrecognized.
UNKNOWN_KEY = "unknown-key"  # A field is unrecognized.
INVALID_TYPE = "invalid-type"  # A field or table has the wrong TOML type.
INVALID_VALUE = (
    "invalid-value"  # A value is out of range or outside the allowed choices.
)
MISSING_FIELD = "missing-field"  # A required field is absent.
FIELD_FOR_KIND = "field-for-kind"  # A field is unavailable for the given kind.
INVALID_NAME = "invalid-name"  # A named table breaks a naming rule.
INVALID_DURATION = (
    "invalid-duration"  # A duration is not a positive number of whole units.
)
INVALID_SIZE = "invalid-size"  # A size is not a positive whole number of MiB or GiB.
INVALID_PORT = "invalid-port"  # A port is outside 1 through 65535.
INVALID_HOST = "invalid-host"  # A routed host is malformed.
INVALID_SERVER = "invalid-server"  # A VPN server is malformed for its kind.
INVALID_DEVICE = (
    "invalid-device"  # A device template has invalid characters or placeholders.
)
INVALID_INTERFACE = "invalid-interface"  # An interface override breaks a naming rule.
MISSING_HOLDER = "missing-holder"  # A holder reference does not name a defined holder.
MISSING_TUNNEL = "missing-tunnel"  # A tunnel reference does not name a defined tunnel.
MISSING_KEY = "missing-key"  # A key reference does not name a defined key.
MISSING_DEFAULT_HOLDER = (
    "missing-default-holder"  # The configuration cannot supply a needed default holder.
)
DUPLICATE_SSH_PORT = (
    "duplicate-ssh-port"  # Two Lima holders use the same management port.
)
HOLDER_CYCLE = "holder-cycle"  # Generated aliases form a loop through SSH holders.
ALIAS_COLLISION = "alias-collision"  # More than one origin generates an SSH alias.
SOCKET_PATH_TOO_LONG = (
    "socket-path-too-long"  # A control socket and its suffix exceed the system limit.
)
MULTIPLE_TAILNETS = (
    "multiple-tailnets"  # A holder is expected to run more than one tailscale tunnel.
)
