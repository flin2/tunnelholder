"""Resolve configured names through a connected VPN's IPv4 DNS servers."""

import math
import secrets
import socket
import struct
import time
from collections import defaultdict
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext
from ipaddress import IPv4Address

from ..errors import ActionFailed, Problem
from ..names import interface_problems

_HEADER = struct.Struct("!6H")
_RECORD = struct.Struct("!HHIH")
_LENGTH = struct.Struct("!H")
_QUESTION = b"\x00\x01\x00\x01"  # A, IN
_MAX_PACKET = 65535
_MAX_ALIASES = 8
_Name = tuple[bytes, ...]
ServerRoute = Callable[[str], AbstractContextManager]


class RouteConflict(ActionFailed):
    """A server was refused before any routing change, so another may be tried."""


class _ReplyError(Exception):
    pass


class _BindingError(Exception):
    pass


def _failure(host: str, reason: str) -> ActionFailed:
    return ActionFailed(
        Problem("host-unresolved", f"Cannot resolve {host!r} using VPN DNS. {reason}")
    )


def _name(host: str) -> _Name:
    return tuple(
        part.encode("ascii").lower() for part in host.removesuffix(".").split(".")
    )


def _wire_name(name: _Name) -> bytes:
    if (
        any(not 1 <= len(label) <= 63 for label in name)
        or sum(len(label) + 1 for label in name) >= 255
    ):
        raise ValueError("invalid DNS name")
    return b"".join(bytes([len(label)]) + label for label in name) + b"\x00"


def _read_name(packet: bytes, offset: int, limit: int) -> tuple[_Name, int]:
    labels = []
    size = 1  # The final zero in the expanded name.
    end = None
    jumps = 0
    while offset < limit:
        length = packet[offset]
        if length == 0:
            return tuple(labels), offset + 1 if end is None else end
        if length >= 192 and offset + 1 < limit:
            target = ((length & 63) << 8) | packet[offset + 1]
            if not _HEADER.size <= target < offset or jumps >= 128:
                break
            if end is None:
                end = offset + 2
            # A followed name must end before the pointer that referenced it.
            limit, offset = offset, target
            jumps += 1
            continue
        size += length + 1
        if length > 63 or size > 255 or offset + 1 + length > limit:
            break
        labels.append(packet[offset + 1 : offset + 1 + length].lower())
        offset += length + 1
    raise _ReplyError("The VPN DNS server returned a malformed name.")


def _reply_header(
    packet: bytes, identifier: int, queried: _Name
) -> tuple[int, int, int, int]:
    if len(packet) < _HEADER.size:
        raise _ReplyError("The VPN DNS reply has an incomplete header.")
    reply_id, flags, questions, answers, authority, extra = _HEADER.unpack_from(packet)
    # A standard reply sets QR and clears the opcode and reserved bit.
    if reply_id != identifier or flags & 0xF840 != 0x8000 or questions != 1:
        raise _ReplyError("The VPN DNS reply does not match the query.")
    name, offset = _read_name(packet, _HEADER.size, len(packet))
    if name != queried or packet[offset : offset + len(_QUESTION)] != _QUESTION:
        raise _ReplyError("The VPN DNS reply does not match the question.")
    return flags, offset + len(_QUESTION), answers, authority + extra


def _answers(
    packet: bytes, offset: int, answers: int, other_records: int
) -> tuple[dict[_Name, list[IPv4Address]], dict[_Name, _Name]]:
    addresses = defaultdict(list)
    aliases = {}
    for index in range(answers + other_records):
        name, offset = _read_name(packet, offset, len(packet))
        if offset + _RECORD.size > len(packet):
            raise _ReplyError("The VPN DNS reply has an incomplete record.")
        kind, record_class, _, size = _RECORD.unpack_from(packet, offset)
        start = offset + _RECORD.size
        offset = start + size
        if offset > len(packet):
            raise _ReplyError("The VPN DNS reply has an incomplete record.")
        if index >= answers or record_class != 1:
            continue
        if kind == 1:
            if size != 4:
                raise _ReplyError("The VPN DNS reply has a malformed IPv4 record.")
            addresses[name].append(IPv4Address(packet[start:offset]))
        elif kind == 5:
            alias, end = _read_name(packet, start, offset)
            if not alias or end != offset:
                raise _ReplyError("The VPN DNS reply has a malformed alias.")
            if aliases.setdefault(name, alias) != alias:
                raise _ReplyError("The VPN DNS reply has conflicting aliases.")
    if offset != len(packet):
        raise _ReplyError("The VPN DNS reply has unexpected data after its records.")
    return addresses, aliases


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _read_exact(sock: socket.socket, length: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < length:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise _ReplyError("The VPN DNS server closed an incomplete TCP reply.")
        data.extend(chunk)
    return bytes(data)


def _exchange(
    query: bytes, server: str, device: bytes, kind: int, deadline: float
) -> bytes:
    _remaining(deadline)
    with socket.socket(socket.AF_INET, kind) as sock:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device)
        except OSError as error:
            raise _BindingError from error
        sock.settimeout(_remaining(deadline))
        sock.connect((server, 53))
        sock.settimeout(_remaining(deadline))
        if kind == socket.SOCK_STREAM:
            sock.sendall(_LENGTH.pack(len(query)) + query)
            (length,) = _LENGTH.unpack(_read_exact(sock, _LENGTH.size, deadline))
            return _read_exact(sock, length, deadline)
        sock.sendall(query)
        # Reserve time for one retransmission if the UDP query or reply is lost.
        sock.settimeout(min(2.0, _remaining(deadline) / 2))
        try:
            return sock.recv(_MAX_PACKET)
        except TimeoutError:
            sock.settimeout(_remaining(deadline))
            sock.sendall(query)
            sock.settimeout(_remaining(deadline))
            return sock.recv(_MAX_PACKET)


def _ask(
    name: _Name, server: str, device: bytes, deadline: float
) -> tuple[dict[_Name, list[IPv4Address]], dict[_Name, _Name]]:
    identifier = secrets.randbits(16)
    query = _HEADER.pack(identifier, 0x0100, 1, 0, 0, 0) + _wire_name(name) + _QUESTION
    reply = _exchange(query, server, device, socket.SOCK_DGRAM, deadline)
    flags, *records = _reply_header(reply, identifier, name)
    if flags & 0x0200:
        reply = _exchange(query, server, device, socket.SOCK_STREAM, deadline)
        flags, *records = _reply_header(reply, identifier, name)
        if flags & 0x0200:
            raise _ReplyError("The VPN DNS server returned a truncated TCP reply.")
    if flags & 0x000F:
        raise _ReplyError("The VPN DNS server returned an error for the lookup.")
    return _answers(reply, *records)


def liveness_query(host: str) -> tuple[int, bytes]:
    """Return an ID and a query whose reply, whatever it says, proves a round trip."""
    try:
        wire = _wire_name(_name(host))
    except ValueError:
        wire = _wire_name((b"localhost",))
    identifier = secrets.randbits(16)
    return identifier, _HEADER.pack(identifier, 0x0100, 1, 0, 0, 0) + wire + _QUESTION


def answers_query(packet: bytes, identifier: int) -> bool:
    """Accept any reply to the query, including one that reports an error."""
    if len(packet) < _HEADER.size:
        return False
    reply_id, flags, *_ = _HEADER.unpack_from(packet)
    return reply_id == identifier and bool(flags & 0x8000)


def safe_address(address: IPv4Address) -> bool:
    return address.packed[0] != 0 and not (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
    )


def _lookup(
    name: _Name, server: str, device: bytes, deadline: float
) -> tuple[str, ...]:
    seen = {name}
    while True:
        addresses, aliases = _ask(name, server, device, deadline)
        _remaining(deadline)
        target = name
        while target in aliases:
            if target in addresses:
                raise _ReplyError("The VPN DNS reply has both an alias and an address.")
            target = aliases[target]
            if target in seen or len(seen) > _MAX_ALIASES:
                raise _ReplyError("The VPN DNS alias chain loops or is too long.")
            seen.add(target)
        if target in addresses:
            if not all(safe_address(address) for address in addresses[target]):
                raise _ReplyError("The VPN DNS reply contains an unsafe IPv4 address.")
            return tuple(dict.fromkeys(map(str, addresses[target])))
        if target == name:
            raise _ReplyError("The VPN DNS reply has no IPv4 answer for the lookup.")
        name = target


def resolve(
    hosts: Sequence[str],
    servers: Sequence[str],
    device: str,
    *,
    timeout: float = 10.0,
    route: ServerRoute = nullcontext,
) -> dict[str, tuple[str, ...]]:
    """Resolve all names in order or raise a host-unresolved failure."""
    unique_hosts = tuple(dict.fromkeys(hosts))
    if not unique_hosts:
        return {}
    first = unique_hosts[0]
    if not math.isfinite(timeout) or timeout <= 0:
        raise _failure(first, "The VPN DNS timeout must be positive and finite.")
    deadline = time.monotonic() + timeout
    if not servers:
        raise _failure(first, "The VPN did not supply an IPv4 DNS server.")
    try:
        addresses = tuple(dict.fromkeys(IPv4Address(server) for server in servers))
    except ValueError:
        raise _failure(first, "The VPN supplied an invalid IPv4 DNS server.") from None
    if not all(safe_address(address) for address in addresses):
        raise _failure(first, "The VPN supplied an unsafe IPv4 DNS server.")
    if not hasattr(socket, "SO_BINDTODEVICE") or interface_problems(device):
        raise _failure(first, "DNS sockets cannot bind to the VPN interface.")
    binding = device.encode("ascii") + b"\x00"

    result = {}
    for position, host in enumerate(unique_hosts):
        try:
            name = _name(host)
            _wire_name(name)
        except ValueError:
            raise _failure(host, "The configured name is invalid for DNS.") from None
        # Reserve time for later lookups even if a server is silent.
        now = time.monotonic()
        host_deadline = now + (deadline - now) / (len(unique_hosts) - position)
        conflict = None
        for index, server in enumerate(addresses):
            now = time.monotonic()
            attempt = now + (host_deadline - now) / (len(addresses) - index)
            if now >= attempt:
                reason = "The VPN DNS lookup timed out."
                continue
            try:
                with route(str(server)):
                    result[host] = _lookup(name, str(server), binding, attempt)
            except RouteConflict as error:
                conflict = error.problems
            except _BindingError:
                raise _failure(
                    host, "DNS sockets cannot bind to the VPN interface."
                ) from None
            except TimeoutError:
                reason = "The VPN DNS lookup timed out."
            except OSError:
                reason = "The VPN DNS server could not be reached."
            except _ReplyError as error:
                reason = str(error)
            else:
                break
        else:
            if conflict:
                raise ActionFailed(conflict)
            raise _failure(host, reason)
    return result
