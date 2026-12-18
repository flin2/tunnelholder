"""Read a client OpenVPN profile and write the holder's OpenVPN input."""

import base64
import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from io import StringIO
from pathlib import Path
from typing import NoReturn

from ..errors import ActionFailed, ConfigError, Problem

CREDENTIAL_LIMIT = 127
_PROFILE_LIMIT = 960 * 1024
_BLOCK_LIMIT = 512 * 1024
_LINE_LIMIT = 256
_SPACE = " \t\r\v\f"
_CREDENTIAL_BREAK = re.compile(r"[\x00\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_NUMERIC_HOST = re.compile(r"[0-9.]+")
_DIGITS = re.compile(r"[0-9]+")
_INTEGER = re.compile(r"[+-]?[0-9]+")
_PROTOCOLS = {
    "udp": "udp",
    "udp4": "udp",
    "tcp": "tcp",
    "tcp4": "tcp",
    "tcp-client": "tcp",
    "tcp4-client": "tcp",
}

_FILE_OPTIONS = frozenset(
    "ca cert key pkcs12 extra-certs tls-auth tls-crypt tls-crypt-v2 crl-verify".split()
)
_INLINE_OPTIONS = _FILE_OPTIONS | {"peer-fingerprint"}
_KEPT = _INLINE_OPTIONS | frozenset(
    """
    client tls-client pull remote proto port remote-random resolv-retry nobind
    lport persist-key persist-tun explicit-exit-notify connect-retry-max
    key-direction remote-cert-tls remote-cert-ku remote-cert-eku ns-cert-type
    verify-x509-name tls-version-min tls-version-max tls-cipher tls-ciphersuites
    tls-groups tls-cert-profile ecdh-curve cipher data-ciphers
    data-ciphers-fallback ncp-ciphers auth replay-window reneg-sec reneg-bytes
    reneg-pkts ping ping-restart ping-exit ping-timer-rem keepalive inactive
    hand-window tran-window tls-timeout tls-exit tun-mtu tun-mtu-extra mssfix
    fragment sndbuf rcvbuf fast-io passtos tcp-nodelay comp-lzo compress
    comp-noadapt allow-compression disable-occ push-peer-info verb mute
    mute-replay-warnings auth-nocache
    """.split()
)
_DROPPED = frozenset(
    """
    dev dev-type auth-user-pass static-challenge float script-security
    auth-retry server-poll-timeout connect-timeout connect-retry route-nopull
    route-noexec ifconfig-noexec ifconfig-nowarn disable-dco route-delay
    route-method remote-random-hostname ignore-unknown-option ip-win32
    block-outside-dns register-dns dhcp-renew dhcp-release tap-sleep win-sys
    keysize ncp-disable no-iv key-method compat-names no-name-remapping prng
    max-routes tun-ipv6 opt-verify dh setenv
    """.split()
)
_DROPPED_ENV = {
    "CLIENT_CERT",
    "PUSH_PEER_INFO",
    "FORWARD_COMPATIBLE",
    "SERVER_POLL_TIMEOUT",
}
_RUNS_CODE = frozenset(
    """
    up down down-pre route-up route-pre-down ipchange tls-verify
    auth-user-pass-verify learn-address client-connect client-disconnect
    dns-updown iproute plugin up-restart up-delay engine providers
    """.split()
)
_HOLDER_FILES = frozenset(
    """
    config cd chroot askpass capath tmp-dir log log-append status writepid
    tls-export-cert management daemon syslog user group mlock nice mark
    bind-dev dev-node genkey mktun rmtun
    """.split()
)
_ROUTING = frozenset(
    """
    redirect-gateway redirect-private route route-ipv6 route-gateway
    route-metric ifconfig ifconfig-ipv6 topology dhcp-option dns block-ipv6
    lladdr txqueuelen pull-filter
    """.split()
)
_UNSUPPORTED = {
    "connection",
    "cryptoapicert",
    "secret",
    "no-replay",
    "tls-remote",
    "local",
    "bind",
    "rport",
}

# Only known names are safe to quote. A stray key line may look like an option.
_KNOWN = (
    _KEPT
    | _DROPPED
    | _RUNS_CODE
    | _HOLDER_FILES
    | _ROUTING
    | _UNSUPPORTED
    | {
        "http-proxy",
        "http-proxy-option",
        "http-proxy-user-pass",
        "http-proxy-retry",
        "socks-proxy",
        "socks-proxy-retry",
        "pkcs11-id",
        "pkcs11-providers",
        "management-client",
        "management-query-passwords",
        "management-hold",
    }
)

_CODE_REASON = "would run a program on the holder"
_CODE_FIX = (
    "Delete the line; TunnelHolder sets up the tunnel's address and routes itself."
)
_FILES_REASON = "would use holder files or change the holder process"
_FILES_FIX = "Delete the line; TunnelHolder runs OpenVPN with its own log and state."
_ROUTING_REASON = "would change routing, addresses or DNS on the holder"
_ROUTING_FIX = (
    "Delete the line; list the hosts to reach as destinations or extra_hosts."
)
_CREDENTIAL_REASON = "would supply credentials outside TunnelHolder's login"
_CREDENTIAL_FIX = (
    "Replace the whole line or block with just auth-user-pass. "
    "TunnelHolder asks for the password unless you set password_command."
)
_PROXY_CREDENTIAL_FIX = "Use a profile that does not require an HTTP proxy."
_UNSUPPORTED_REASON = "is not supported"
_UNSUPPORTED_FIX = (
    "TunnelHolder does not support this; see the OpenVPN section of docs/tunnels.md."
)
_UNKNOWN_FIX = (
    "Delete the line if the connection works without it, "
    "or report it with the provider's name."
)
_SYNTAX_FIX = "Correct the line in the OpenVPN file, or get a fresh copy of the file."

_Remote = tuple[str, int, str]
_Challenge = tuple[str, bool, str]


@dataclass(frozen=True)
class Profile:
    text: str = field(repr=False)
    remotes: tuple[_Remote, ...]
    credentials: bool
    challenge: _Challenge | None


def _subject(token: str) -> str:
    name = token[1:-1] if token.startswith("<") and token.endswith(">") else token
    return repr(token) if name.removeprefix("--") in _KNOWN else "the directive"


def _refusal(name: str, args: list[str]) -> tuple[str, str] | None:
    if name in {"engine", "providers", "plugin"}:
        return "would load code on the holder", _CODE_FIX
    if name in _RUNS_CODE or (name == "script-security" and args not in (["0"], ["1"])):
        return _CODE_REASON, _CODE_FIX
    if (
        name in _HOLDER_FILES
        or name.startswith("management-")
        or (name == "crl-verify" and len(args) > 1 and args[1] == "dir")
    ):
        return _FILES_REASON, _FILES_FIX
    if name in _ROUTING:
        return _ROUTING_REASON, _ROUTING_FIX
    if name == "http-proxy-user-pass":
        return _CREDENTIAL_REASON, _PROXY_CREDENTIAL_FIX
    if name == "auth-user-pass" and args:
        return _CREDENTIAL_REASON, _CREDENTIAL_FIX
    if (
        name in _UNSUPPORTED
        or name.startswith(("http-proxy", "socks-proxy", "pkcs11-"))
        or (name == "dev" and args and args[0].startswith("tap"))
        or (name == "dev-type" and args != ["tun"])
        or (name == "lport" and args != ["0"])
        or (name == "setenv" and (not args or args[0] not in _DROPPED_ENV))
    ):
        fix = (
            _UNSUPPORTED_FIX + " Replace it with verify-x509-name."
            if name == "tls-remote"
            else _UNSUPPORTED_FIX
        )
        return _UNSUPPORTED_REASON, fix
    return None


def _arguments(line: str) -> Iterator[str]:
    """Read OpenVPN's tokens, including quotes at the start of a token."""
    pos = 0
    while pos < len(line):
        if line[pos] in _SPACE:
            pos += 1
            continue
        if line[pos] in "#;":
            return

        quote = line[pos] if line[pos] in "\"'" else None
        if quote:
            pos += 1
        token = []
        while pos < len(line):
            char = line[pos]
            pos += 1
            if char == quote or (quote is None and char in _SPACE):
                break
            if char == "\\" and quote != "'":
                if pos == len(line) or line[pos] not in '\\"' + _SPACE:
                    raise ValueError("has an invalid backslash escape")
                char = line[pos]
                pos += 1
            token.append(char)
        else:
            if quote:
                raise ValueError("has an unterminated quote")
        yield "".join(token)


def _physical_lines(text: str) -> Iterator[tuple[int, str, int]]:
    for number, raw in enumerate(StringIO(text, newline="\n"), 1):
        line = raw.removesuffix("\n")
        ended = line != raw
        if ended:
            line = line.removesuffix("\r")
        yield number, line, len(line.encode("utf-8")) + ended


def _quote(arg: str) -> str:
    if not arg or any(char.isspace() or char in "\"'\\#;" for char in arg):
        escaped = arg.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return arg


def valid_remote_host(host: str) -> bool:
    if not _HOST.fullmatch(host):
        return False
    if not _NUMERIC_HOST.fullmatch(host):
        return all(1 <= len(label) <= 63 for label in host.removesuffix(".").split("."))
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


class _Parser:
    def __init__(self, origin: str | Path, *, local: bool) -> None:
        self.origin = origin
        self.local = local
        self.remaining = _PROFILE_LIMIT
        self.directives: list[str] = []
        self.blocks: list[str] = []
        self.inline_tags: set[str] = set()
        self.inline_refs: list[tuple[int, str]] = []
        self.remotes: list[tuple[str, int | None, str | None]] = []
        self.port = 1194
        self.protocol = "udp"
        self.credentials = False
        self.challenge: _Challenge | None = None

    def fail(
        self, reason: str, line: int | None = None, fix: str = _SYNTAX_FIX
    ) -> NoReturn:
        location = f"OpenVPN file {self.origin}"
        if line is not None:
            location += f", line {line}"
        problem = Problem("openvpn-config", f"{location}: {reason}.", fix)
        error = ConfigError if self.local else ActionFailed
        raise error(problem) from None

    def load(
        self, path: Path, line: int | None = None, name: str | None = None
    ) -> bytes:
        try:
            with path.open("rb") as source:
                value = source.read(self.remaining + 1)
        except (OSError, ValueError):
            reason = (
                f"{name!r} could not read its referenced file"
                if name
                else "could not read the file"
            )
            self.fail(reason, line)
        self.remaining -= len(value)
        if self.remaining < 0:
            reason = "the profile and its referenced files exceed 960 KiB"
            if name:
                reason = f"{name!r} makes the profile and its files exceed 960 KiB"
            self.fail(reason, line)
        return value

    def decode(
        self, value: bytes, line: int | None = None, name: str | None = None
    ) -> str:
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError as error:
            if name:
                self.fail(f"{name!r} references a file that is not UTF-8", line)
            self.fail("the file is not UTF-8", value.count(b"\n", 0, error.start) + 1)

    def check_line(self, line: str, size: int, number: int, subject: str) -> None:
        if size >= _LINE_LIMIT:
            self.fail(f"{subject} has a line of 256 bytes or more", number)
        if "\0" in line:
            self.fail(f"{subject} contains a NUL", number)

    def parse(self, text: str) -> Profile:
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as error:
            self.fail("the file is not UTF-8", text.count("\n", 0, error.start) + 1)

        lines = _physical_lines(text.removeprefix("\ufeff"))
        for number, line, size in lines:
            stripped = line.strip(_SPACE)
            leading = stripped.split(maxsplit=1)
            subject = _subject(leading[0]) if leading else "the file"
            self.check_line(line, size, number, subject)
            if stripped.startswith("<") and stripped.endswith(">"):
                self.inline(stripped, number, lines)
                continue

            words = _arguments(line)
            name = ""
            try:
                name = next(words, "").removeprefix("--")
                args = list(words)
            except ValueError as error:
                subject = _subject(name) if name else "the line"
                self.fail(f"{subject} {error}", number)
            if name:
                self.directive(name, args, number)
            elif stripped and stripped[0] not in "#;":
                self.fail("the directive has no name", number)

        for number, name in self.inline_refs:
            if name not in self.inline_tags:
                self.fail(f"{name!r} has no matching inline block", number)
        if not self.remotes:
            self.fail("no 'remote' directive names an OpenVPN server")
        remotes = tuple(
            (host, port if port is not None else self.port, protocol or self.protocol)
            for host, port, protocol in self.remotes
        )
        return Profile(
            "".join(self.directives + self.blocks),
            remotes,
            self.credentials,
            self.challenge,
        )

    def inline(
        self, tag: str, start: int, lines: Iterator[tuple[int, str, int]]
    ) -> None:
        name = tag[1:-1]
        if name == "auth-user-pass":
            self.fail(f"{tag!r} {_CREDENTIAL_REASON}", start, _CREDENTIAL_FIX)
        refusal = _refusal(name, [])
        if refusal:
            reason, fix = refusal
            self.fail(f"{_subject(tag)} {reason}", start, fix)
        if name not in _INLINE_OPTIONS:
            self.fail(
                f"{_subject(tag)} is not an allowed inline block", start, _UNKNOWN_FIX
            )

        content = []
        for number, line, size in lines:
            self.check_line(line, size, number, repr(tag))
            if line.strip(_SPACE) == f"</{name}>":
                self.blocks.append(self.block(name, content, start))
                self.inline_tags.add(name)
                return
            self.check_inline_content(line, number, repr(tag))
            content.append(line)
        self.fail(f"{tag!r} has no closing tag", start)

    def check_inline_content(self, line: str, number: int, subject: str) -> None:
        if line.lstrip().startswith("<"):
            self.fail(f"{subject} contains a nested or malformed inline tag", number)
        if line.endswith("\r"):
            self.fail(
                f"{subject} contains a stray carriage return at the end of a line",
                number,
            )

    def block(self, name: str, content: list[str], number: int) -> str:
        body = "".join(line + "\n" for line in content)
        if len(body.encode("utf-8")) >= _BLOCK_LIMIT:
            self.fail(f"{name!r} requires an inline body under 512 KiB", number)
        return f"<{name}>\n{body}</{name}>\n"

    def directive(self, name: str, args: list[str], line: int) -> None:
        optional = name == "setenv" and args[:1] == ["opt"]
        if optional and self.local:
            if len(args) < 2:
                self.fail("'setenv opt' has no directive", line)
            name, args = args[1].removeprefix("--"), args[2:]

        refusal = _refusal(name, args)
        if refusal:
            reason, fix = refusal
            self.fail(f"{_subject(name)} {reason}", line, fix)
        if name in _DROPPED:
            if not self.local:
                self.fail(f"{name!r} cannot appear in a cleaned profile", line)
            self.dropped(name, args, line)
            return
        if name not in _KEPT:
            if optional:
                return
            self.fail("unknown directive", line, _UNKNOWN_FIX)
        if name in _FILE_OPTIONS:
            if not self.local:
                self.fail(
                    f"{name!r} must be an inline block in a cleaned profile", line
                )
            self.file_option(name, args, line)
            return
        if name == "peer-fingerprint" and args == ["[inline]"]:
            if not self.local:
                self.fail(
                    f"{name!r} must be an inline block in a cleaned profile", line
                )
            self.inline_refs.append((line, name))
            return
        if name == "remote":
            self.remote(args, line)
        elif name == "proto":
            self.require_count(name, args, line, 1, 1)
            self.protocol = self.proto(name, args[0], line)
        elif name == "port":
            self.require_count(name, args, line, 1, 1)
            self.port = self.parse_port(name, args[0], line)
        elif name == "verb":
            self.require_count(name, args, line, 1, 1)
            if not _INTEGER.fullmatch(args[0]):
                self.fail("'verb' needs an integer", line)
            verbosity = int(args[0])
            if verbosity < -(2**31):
                self.fail("'verb' is outside OpenVPN's integer range", line)
            if verbosity > 4:
                args = ["4"]
        self.write(name, args, line)

    def require_count(
        self, name: str, args: list[str], line: int, minimum: int, maximum: int
    ) -> None:
        if not minimum <= len(args) <= maximum:
            self.fail(f"{name!r} has the wrong number of arguments", line)

    def dropped(self, name: str, args: list[str], line: int) -> None:
        if name == "dev":
            self.require_count(name, args, line, 1, 1)
        elif name == "auth-user-pass":
            self.credentials = True
        elif name == "static-challenge":
            self.require_count(name, args, line, 2, 3)
            form = args[2] if len(args) == 3 else "scrv1"
            if (
                not args[0]
                or args[1] not in {"0", "1"}
                or form not in {"scrv1", "concat"}
            ):
                self.fail(
                    "'static-challenge' needs text, echo 0 or 1, "
                    "and form scrv1 or concat",
                    line,
                )
            self.challenge = (args[0], args[1] == "1", form)

    def file_option(self, name: str, args: list[str], line: int) -> None:
        self.require_count(name, args, line, 1, 2 if name == "tls-auth" else 1)
        if len(args) == 2:
            if args[1] not in {"0", "1"}:
                self.fail("'tls-auth' needs a key direction of 0 or 1", line)
            self.write("key-direction", args[1:], line)
        if args[0] == "[inline]":
            self.inline_refs.append((line, name))
            return

        raw = self.load(Path(self.origin).parent / args[0], line, name)
        if name == "pkcs12":
            encoded = base64.b64encode(raw).decode("ascii")
            content = [encoded[pos : pos + 64] for pos in range(0, len(encoded), 64)]
        else:
            body = self.decode(raw, line, name)
            content = []
            for _, value, _ in _physical_lines(body):
                self.check_line(value, len(value.encode("utf-8")) + 1, line, repr(name))
                self.check_inline_content(value, line, repr(name))
                content.append(value)
        self.blocks.append(self.block(name, content, line))

    def write(self, name: str, args: list[str], line: int) -> None:
        written = " ".join([name, *(_quote(arg) for arg in args)]) + "\n"
        if len(written.encode("utf-8")) >= _LINE_LIMIT:
            self.fail(f"{name!r} would produce a line of 256 bytes or more", line)
        self.directives.append(written)

    def proto(self, name: str, value: str, line: int) -> str:
        if value not in _PROTOCOLS:
            self.fail(f"{name!r} has an unsupported protocol", line, _UNSUPPORTED_FIX)
        return _PROTOCOLS[value]

    def parse_port(self, name: str, value: str, line: int) -> int:
        if not _DIGITS.fullmatch(value) or not 1 <= int(value) <= 65535:
            self.fail(f"{name!r} needs a port from 1 to 65535", line)
        return int(value)

    def remote(self, args: list[str], line: int) -> None:
        self.require_count("remote", args, line, 1, 3)
        host = args[0]
        if not valid_remote_host(host):
            self.fail(
                "'remote' needs a DNS name or IPv4 address", line, _UNSUPPORTED_FIX
            )
        port = self.parse_port("remote", args[1], line) if len(args) >= 2 else None
        protocol = self.proto("remote", args[2], line) if len(args) == 3 else None
        if len(self.remotes) == 32:
            self.fail("'remote' exceeds the limit of 32 servers", line)
        self.remotes.append((host, port, protocol))


def read_profile(path: str | Path) -> Profile:
    """Read a client profile and inline its referenced files."""
    parser = _Parser(path, local=True)
    return parser.parse(parser.decode(parser.load(Path(path))))


def parse_cleaned(text: str, origin: str | Path) -> Profile:
    """Check and canonicalize the inline-only profile received by the holder."""
    return _Parser(origin, local=False).parse(text)


def compose_password(password: str, response: str, form: str) -> str:
    """Compose the password for the OpenVPN server's static challenge."""
    if form == "concat":
        return password + response
    if form != "scrv1":
        raise ValueError("unknown OpenVPN static challenge form")
    encoded = base64.b64encode(password.encode("utf-8")).decode("ascii")
    answer = base64.b64encode(response.encode("utf-8")).decode("ascii")
    return f"SCRV1:{encoded}:{answer}"


def build_input(text: str, username: str | None, password: str | None) -> str:
    """Append the holder's validated credential block to the cleaned profile."""
    if username is None and password is None:
        return text

    for name, value in (("username", username), ("password", password)):
        if (
            not value
            or _CREDENTIAL_BREAK.search(value)
            or value.lstrip(_SPACE).startswith("</auth-user-pass>")
        ):
            raise ActionFailed(
                Problem(
                    "openvpn-config", f"The OpenVPN {name} is not a valid credential."
                )
            )
        try:
            size = len(value.encode("utf-8"))
        except UnicodeEncodeError:
            raise ActionFailed(
                Problem("openvpn-config", f"The OpenVPN {name} is not UTF-8.")
            ) from None
        if size > CREDENTIAL_LIMIT:
            raise ActionFailed(
                Problem(
                    "openvpn-config",
                    f"The OpenVPN {name} exceeds {CREDENTIAL_LIMIT} UTF-8 bytes.",
                )
            )
    separator = "\n" if text and not text.endswith("\n") else ""
    block = f"<auth-user-pass>\n{username}\n{password}\n</auth-user-pass>\n"
    return text + separator + block


def rewrite_remotes(
    text: str, remotes: Iterable[_Remote], *, client_credentials: bool = False
) -> str:
    """Write preflight endpoints and limit log verbosity for client credentials."""
    replacements = []
    for host, port, protocol in remotes:
        transport = {"tcp": "tcp-client", "udp": "udp"}.get(protocol)
        replacement = f"remote {host} {port} {transport}\n"
        if (
            not valid_remote_host(host)
            or type(port) is not int
            or not 1 <= port <= 65535
            or transport is None
            or len(replacement.encode("ascii")) >= _LINE_LIMIT
        ):
            raise ActionFailed(
                Problem("openvpn-config", "Invalid OpenVPN remote endpoint.")
            )
        replacements.append(replacement)

    result = []
    lines = StringIO(text, newline="\n")
    for raw in lines:
        if raw.startswith("<"):
            result.append(raw)
            break
        if raw.startswith("remote "):
            result.extend(replacements)
            replacements.clear()
        elif client_credentials and raw.startswith("verb ") and int(raw[5:]) > 2:
            result.append("verb 2\n")
        else:
            result.append(raw)
    # Inline data can contain lines beginning with remote or verb.
    result.extend(lines)
    return "".join(result)
