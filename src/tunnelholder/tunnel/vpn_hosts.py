"""Maintain temporary VPN mappings under the same hosts-file lock as vpn-slice."""

import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from fcntl import LOCK_EX, LOCK_SH, flock
from io import BytesIO
from ipaddress import IPv4Address
from json import load
from pathlib import Path
from typing import NamedTuple

_TOKEN = r"[0-9a-f]{32}"
_OWNER = r"[0-9]+:(?!-)(?!\.{1,2}:)[A-Za-z0-9_.-]{1,15}:[1-9][0-9]*:[0-9]+"
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
_NAME = rf"{_LABEL}(?:\.{_LABEL})*\.?"
_NUMBER = r"(?:0[xX][0-9a-fA-F]+|[0-9]+)"
_NUMERIC_NAME = rf"{_NUMBER}(?:\.{_NUMBER})*\.?"
_TAG = "tunnelholder-vpn-dns"
_ROW = re.compile(
    (
        r"(?P<address>[0-9]{1,3}(?:\.[0-9]{1,3}){3})\t"
        rf"(?P<name>{_NAME})\t# {_TAG} "
        rf"(?P<token>{_TOKEN}) (?P<owner>{_OWNER})\r?\n?"
    ).encode("ascii")
)


class _HostsError(Exception):
    pass


def owner(uid: int, device: str, pid: int, pid_start: str) -> str:
    """Encode the recorded process identity for later cleanup."""
    result = f"{uid}:{device}:{pid}:{pid_start}"
    _validate_owner(result)
    return result


def _validate_owner(value: str) -> None:
    if not re.fullmatch(_OWNER, value):
        raise ValueError("Invalid hosts mapping owner.")


def _validate_token(value: str) -> None:
    if not re.fullmatch(_TOKEN, value):
        raise ValueError("Invalid hosts mapping token.")


@contextmanager
def _locked(path: Path, *, write: bool = False) -> Iterator[int]:
    flags = os.O_RDWR if write else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise _HostsError("The hosts path must be a regular file.")
        flock(fd, LOCK_EX if write else LOCK_SH)
        if not os.path.samestat(opened, path.lstat()):
            raise _HostsError("The hosts file changed while acquiring its lock.")
        yield fd
    finally:
        os.close(fd)


def _read(fd: int) -> bytes:
    with open(fd, "rb", closefd=False) as stream:
        return stream.read()


def _write(fd: int, data: bytes, offset: int) -> None:
    if data and os.pwrite(fd, data, offset) != len(data):
        raise OSError("Short hosts write.")
    os.ftruncate(fd, offset + len(data))
    os.fsync(fd)


def _update(fd: int, previous: bytes, updated: bytes) -> None:
    if updated == previous:
        return
    # An append leaves the existing data untouched even if the write fails.
    offset = len(previous) if updated.startswith(previous) else 0
    try:
        _write(fd, updated[offset:], offset)
    except OSError:
        try:
            _write(fd, previous[offset:], offset)
        except OSError:
            raise _HostsError("Could not restore the previous hosts file.") from None
        raise _HostsError("Could not write the hosts file.") from None


def _canonical(name: bytes) -> bytes:
    return name.lower().removesuffix(b".")


class Claim(NamedTuple):
    identity: tuple[str, str]
    spellings: set[str]
    addresses: set[str]

    def covers(self, host: str, addresses: tuple[str, ...]) -> bool:
        # A differently dotted spelling can resolve independently via a search domain.
        return (
            host.lower() in self.spellings
            or not addresses
            or not self.addresses.isdisjoint(addresses)
        )


def entries(path: Path) -> dict[str, tuple[str, str]]:
    """Read this helper's tagged rows, indexed by normalized hostname."""
    rows, _ = snapshot(path)
    return {key: claim.identity for key, claim in rows.items()}


def snapshot(path: Path) -> tuple[dict[str, Claim], tuple[int, ...]]:
    """Read tagged rows and file identity and timestamps under the same lock."""
    with _locked(path) as fd:
        info = os.fstat(fd)
        stamp = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        rows = {}
        for line in BytesIO(_read(fd)):
            if row := _ROW.fullmatch(line):
                key = _canonical(row["name"]).decode("ascii")
                identity = row["token"].decode("ascii"), row["owner"].decode("ascii")
                claim = rows.setdefault(key, Claim(identity, set(), set()))
                claim.spellings.add(row["name"].decode("ascii").lower())
                claim.addresses.add(row["address"].decode("ascii"))
        return rows, stamp


def present(path: Path, owner: str) -> bool:
    """Check whether this recorded process owns any rows."""
    _validate_owner(owner)
    target = owner.encode("ascii")
    with _locked(path) as fd:
        return any(
            row["owner"] == target
            for line in BytesIO(_read(fd))
            if (row := _ROW.fullmatch(line))
        )


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Repeated hosts mapping name.")
        result[name] = value
    return result


def _validated_rows(payload: object, token: str, owner: str) -> dict[bytes, bytes]:
    if not isinstance(payload, dict):
        raise ValueError("Expected an object of hosts mappings.")
    rows = {}
    approved = {}
    for name, addresses in payload.items():
        if (
            not re.fullmatch(_NAME, name)
            or len(name.removesuffix(".")) > 253
            or re.fullmatch(_NUMERIC_NAME, name)
        ):
            raise ValueError("Invalid hosts mapping name.")
        spelling = name.encode("ascii").lower()
        if spelling in rows or not isinstance(addresses, list) or not addresses:
            raise ValueError("Invalid hosts mapping address list.")
        for address in addresses:
            if not isinstance(address, str):
                raise ValueError("Expected an IPv4 address string.")
            ip = IPv4Address(address)
            if (
                ip.packed[0] == 0
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
            ):
                raise ValueError("Unsafe hosts mapping address.")
        if approved.setdefault(_canonical(spelling), addresses) != addresses:
            raise ValueError("Conflicting hosts mapping addresses.")
        rows[spelling] = b"".join(
            f"{address}\t{name}\t# {_TAG} {token} {owner}\n".encode("ascii")
            for address in dict.fromkeys(addresses)
        )
    return rows


def _publish(path: Path, token: str, owner: str, payload: object) -> None:
    _validate_token(token)
    _validate_owner(owner)
    rows = _validated_rows(payload, token, owner)
    if not rows:
        return
    requested = {_canonical(name) for name in rows}
    token_bytes, owner_bytes = token.encode("ascii"), owner.encode("ascii")
    with _locked(path, write=True) as fd:
        previous = _read(fd)
        for line in BytesIO(previous):
            row = _ROW.fullmatch(line)
            if row and (row["token"] == token_bytes or row["owner"] == owner_bytes):
                raise _HostsError("A hosts mapping already uses this launch identity.")
            parts = re.split(rb"[#\x00]", line, maxsplit=1)[0].split()
            if any(_canonical(name) in requested for name in parts[1:]):
                raise _HostsError("A hosts entry already uses a requested name.")
        additions = b"".join(rows.values())
        if previous and not previous.endswith(b"\n"):
            # Prepending keeps an existing unterminated final line byte-for-byte.
            _update(fd, previous, additions + previous)
        else:
            _update(fd, previous, previous + additions)


def _remove(path: Path, selector: str, *, by_token: bool) -> None:
    if by_token:
        _validate_token(selector)
    else:
        _validate_owner(selector)
    field = "token" if by_token else "owner"
    target = selector.encode("ascii")
    with _locked(path, write=True) as fd:
        previous = _read(fd)
        retained = b"".join(
            line
            for line in BytesIO(previous)
            if not (row := _ROW.fullmatch(line)) or row[field] != target
        )
        _update(fd, previous, retained)


def _main(args: list[str]) -> int:
    try:
        match args:
            case ["publish", path, token, owner]:
                _publish(
                    Path(path), token, owner, load(sys.stdin, object_pairs_hook=_unique)
                )
            case [operation, path, selector] if operation in {"disconnect", "remove"}:
                _remove(Path(path), selector, by_token=operation == "disconnect")
            case _:
                raise _HostsError("Invalid hosts helper arguments.")
    except _HostsError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("Could not process temporary VPN hosts mappings.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
