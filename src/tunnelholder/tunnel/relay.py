"""Carry an SSH byte stream through a running tunnel's network namespace."""

import errno
import math
import os
import select
import socket
import time
from contextlib import ExitStack, closing, suppress

from .. import names
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import records
from . import netns

_CONNECT_TIMEOUT = 10
_CHUNK = 65536


class _Stopped(Exception):
    pass


def _arguments(args) -> int:
    problems = names.name_problems("holder", args.holder or "")
    problems.extend(names.name_problems("tunnel", args.tunnel))
    if any(mark in args.host for mark in "\r\n"):
        problems.append("HOST must be text without a line break.")
    digits = args.port.lstrip("0")
    port = (
        int(digits)
        if digits.isascii() and digits.isdecimal() and len(digits) <= 5
        else 0
    )
    if not 1 <= port <= 65535:
        problems.append("PORT must be an integer from 1 to 65535.")
    if problems:
        raise ConfigError(Problem("invalid-agent-input", " ".join(problems)))
    return port


def _wait(
    watch: netns.Watch, interests: dict[int, int], timeout: float | None = None
) -> dict[int, int]:
    poller = select.poll()
    for fd, events in interests.items():
        poller.register(fd, events)
    watched = watch.fileno()
    if watched is not None:
        poller.register(watched, select.POLLIN)

    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        remaining = None if deadline is None else max(0, deadline - time.monotonic())
        delay = None if remaining is None else math.ceil(1000 * remaining)
        if watched is None:
            delay = 1000 if delay is None else min(1000, delay)
        ready = dict(poller.poll(delay))
        if watched in ready or (watched is None and not watch.alive()):
            raise _Stopped
        if ready or (deadline is not None and time.monotonic() >= deadline):
            return ready


def _connect(sock: socket.socket, address: str, port: int, watch: netns.Watch) -> bool:
    sock.setblocking(False)
    # records.read validates each literal IPv4 address before we get here.
    error = sock.connect_ex((address, port))
    if error in (errno.EINPROGRESS, errno.EALREADY, errno.EINTR, errno.EWOULDBLOCK):
        if not _wait(watch, {sock.fileno(): select.POLLOUT}, _CONNECT_TIMEOUT):
            return False
        error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    return error in (0, errno.EISCONN)


def _copy(sock: socket.socket, watch: netns.Watch) -> None:
    write_socket = memoryview(b"")
    write_output = memoryview(b"")
    stdin_open = True
    fd = sock.fileno()
    with ExitStack() as resources:
        for stream in (0, 1):
            resources.callback(os.set_blocking, stream, os.get_blocking(stream))
            os.set_blocking(stream, False)

        while True:
            # Read only when the corresponding buffer has drained.
            events = 0 if write_output else select.POLLIN
            if write_socket:
                events |= select.POLLOUT
            interests = {fd: events} if events else {}
            if stdin_open and not write_socket:
                interests[0] = select.POLLIN
            if write_output:
                interests[1] = select.POLLOUT
            ready = _wait(watch, interests)

            if 1 in ready:
                with suppress(BlockingIOError):
                    write_output = write_output[os.write(1, write_output) :]
            # POLLHUP and POLLERR also wake the requested socket operations.
            socket_events = ready.get(fd, 0)
            closed = socket_events & (select.POLLHUP | select.POLLERR)
            if not write_output and (closed or socket_events & select.POLLIN):
                with suppress(BlockingIOError):
                    data = sock.recv(_CHUNK)
                    if not data:
                        return
                    write_output = memoryview(data)
            if write_socket and (closed or socket_events & select.POLLOUT):
                with suppress(BlockingIOError):
                    write_socket = write_socket[sock.send(write_socket) :]
            if 0 in ready:
                with suppress(BlockingIOError):
                    data = os.read(0, _CHUNK)
                    if data:
                        write_socket = memoryview(data)
                    else:
                        stdin_open = False
                        sock.shutdown(socket.SHUT_WR)


def agent_relay(ctx) -> None:
    port = _arguments(ctx.args)
    name, host, holder = ctx.args.tunnel, ctx.args.host, ctx.args.holder
    env = ctx.env
    missing = (
        f"Tunnel {name!r} is not running on this holder. "
        f"Run th tunnel up {name} --on {holder}."
    )
    record = records.read(name, env)
    if record is None:
        raise SystemExit(missing)
    match = records.match(record, env)
    if match.state == "mismatch":
        raise SystemExit(
            f"Tunnel {name!r} has a process identity mismatch. Inspect {match.path}."
        )
    if match.state != "running":
        raise SystemExit(missing)
    if record["mode"] == "system":
        raise SystemExit(
            f"Tunnel {name!r} runs in system mode on this holder. "
            f"Run th tunnel down {name} --on {holder} first."
        )
    if records.helper_state(record, env) != "running":
        raise SystemExit(missing)

    carried = next(
        (
            item
            for item in record["definition"]["hosts"]
            if item.casefold() == host.casefold()
        ),
        None,
    )
    if carried is None:
        up = f"th tunnel up {name} --on {holder}"
        if record["definition"].get("kind") == "openvpn":
            fix = f"Run th tunnel down {name} --on {holder}, then {up}."
        else:
            fix = f"Run {up} --replace."
        raise SystemExit(f"Host {host!r} is not carried by tunnel {name!r}. {fix}")
    helper, addresses = record["helper"], record["addresses"]
    assert helper is not None and addresses is not None
    pid, start = helper["pid"], helper["pid_start"]
    with closing(netns.Watch(pid, start, env)) as watch:
        try:
            netns.join(pid, start, env)
        except ActionFailed as error:
            raise SystemExit(missing) from error
        try:
            for address in addresses[carried]:
                _wait(watch, {}, 0)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    if _connect(sock, address, port, watch):
                        with suppress(ConnectionError):
                            _copy(sock, watch)
                        return
            _wait(watch, {}, 0)
        except _Stopped as error:
            raise SystemExit(f"Tunnel {name!r} stopped.") from error
    raise SystemExit(f"Cannot connect to {host}:{port} through tunnel {name!r}.")
