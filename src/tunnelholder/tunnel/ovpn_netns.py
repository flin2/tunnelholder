"""Run OpenVPN in a private network namespace with a socket broker outside."""

import errno
import fcntl
import ipaddress
import json
import os
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import deque
from contextlib import ExitStack, closing
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .. import names, paths
from ..errors import ActionFailed, ConfigError, Problem
from . import netns

_REQUEST = struct.Struct("!QI")
_REPLY = struct.Struct("!Q")
_READ = selectors.EVENT_READ
_WRITE = selectors.EVENT_WRITE
_CONNECT_TIMEOUT = 10
_POLL_INTERVAL = 0.2
_CHUNK = 65536
_MAX_STREAMS = 64
_SIGNALS = (signal.SIGHUP, signal.SIGTERM, signal.SIGINT)


@dataclass(frozen=True)
class _Endpoint:
    address: str
    port: int
    protocol: str
    inner: str


def _text(value):
    return isinstance(value, str) and "\0" not in value


def _arguments(args):
    problems = names.name_problems("tunnel", args.name)
    ready = Path(args.ready or "")
    if not ready.is_absolute():
        problems.append("The ready file must be an absolute path.")
    if problems:
        raise ConfigError(Problem("invalid-agent-input", " ".join(problems)))
    return ready


def _settings(stream):
    try:
        obj = json.load(stream, object_pairs_hook=netns._ready_object)
        if not isinstance(obj, dict) or obj.keys() != {
            "device",
            "program",
            "arguments",
            "input",
            "endpoints",
        }:
            raise ValueError
        device = obj["device"]
        program = obj["program"]
        arguments = obj["arguments"]
        config = obj["input"]
        entries = obj["endpoints"]
        if (
            not _text(device)
            or not _text(program)
            or not isinstance(arguments, list)
            or not all(map(_text, arguments))
            or not _text(config)
            or not isinstance(entries, list)
        ):
            raise ValueError

        endpoints = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.keys() != {
                "address",
                "port",
                "protocol",
                "inner",
            }:
                raise ValueError
            endpoint = _Endpoint(**entry)
            if (
                not isinstance(endpoint.address, str)
                or type(endpoint.port) is not int
                or not 1 <= endpoint.port <= 65535
                or endpoint.protocol not in ("udp", "tcp")
                or not isinstance(endpoint.inner, str)
            ):
                raise ValueError
            ipaddress.IPv4Address(endpoint.address)
            endpoints.append(endpoint)
        return [program, *arguments], bytearray(config, "utf-8"), endpoints
    except (ValueError, RecursionError) as error:
        raise ConfigError(
            Problem("invalid-agent-input", "Invalid OpenVPN namespace helper input.")
        ) from error


class _Signals:
    """Defer shutdown to a loop boundary so it cannot interrupt resource ownership."""

    def __init__(self, resources):
        self.pending = None
        for sig in _SIGNALS:
            previous = signal.signal(sig, self._remember)
            resources.callback(signal.signal, sig, previous)

    def _remember(self, sig, _frame):
        if self.pending is None:
            self.pending = sig

    def check(self):
        if self.pending is not None:
            netns._end_helper(self.pending, None)


def _lo_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        flags = fcntl.ioctl(control, netns._SIOCGIFFLAGS, netns._ifreq("lo"))
        up = struct.unpack_from("H", flags, 16)[0] | netns._IFF_UP
        fcntl.ioctl(
            control, netns._SIOCSIFFLAGS, netns._ifreq("lo", struct.pack("H", up))
        )


def _bind_endpoint(endpoint):
    stream = endpoint.protocol == "tcp"
    sock = socket.socket(
        socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM
    )
    try:
        sock.bind((endpoint.inner, endpoint.port))
        if stream:
            sock.listen()
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


def _connect(endpoint):
    # Linux can turn an unspecified destination into a loopback peer.
    if endpoint.address == "0.0.0.0":
        raise OSError(errno.EADDRNOTAVAIL, "Unspecified OpenVPN server address")
    stream = endpoint.protocol == "tcp"
    sock = socket.socket(
        socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM
    )
    try:
        sock.setblocking(False)
        status = sock.connect_ex((endpoint.address, endpoint.port))
        if status == 0:
            return sock, False
        if stream and status in (errno.EINPROGRESS, errno.EINTR):
            return sock, True
        raise OSError(status, os.strerror(status))
    except BaseException:
        sock.close()
        raise


def _broker(channel, endpoints, signals):
    """Open only indexed sockets, finishing TCP connects independently."""
    connecting = {}
    replies = deque()
    try:
        while True:
            signals.check()
            readers, writers, _ = select.select(
                [channel],
                [*connecting, *([channel] if replies else [])],
                [],
                _POLL_INTERVAL,
            )
            signals.check()
            if channel in readers:
                message = channel.recv(_REQUEST.size + 1)
                if not message:
                    return "inner half closed the socket broker"
                token, index = _REQUEST.unpack(message)
                if index >= len(endpoints):
                    raise ValueError("invalid endpoint index")
                try:
                    sock, in_progress = _connect(endpoints[index])
                except OSError:
                    replies.append((token, None))
                else:
                    if in_progress:
                        connecting[sock] = (token, time.monotonic() + _CONNECT_TIMEOUT)
                    else:
                        replies.append((token, sock))

            now = time.monotonic()
            for sock, (token, deadline) in list(connecting.items()):
                if sock in writers and not sock.getsockopt(
                    socket.SOL_SOCKET, socket.SO_ERROR
                ):
                    del connecting[sock]
                    replies.append((token, sock))
                elif sock in writers or now >= deadline:
                    del connecting[sock]
                    sock.close()
                    replies.append((token, None))

            if channel in writers:
                token, sock = replies[0]
                try:
                    if sock is None:
                        channel.send(_REPLY.pack(token))
                    else:
                        # Do not share O_NONBLOCK over SCM_RIGHTS.
                        sock.setblocking(True)
                        socket.send_fds(channel, [_REPLY.pack(token)], [sock.fileno()])
                except BlockingIOError:
                    continue
                except (BrokenPipeError, ConnectionResetError):
                    return "inner half closed the socket broker"
                replies.popleft()
                if sock is not None:
                    sock.close()
    finally:
        for sock in connecting:
            sock.close()
        for _, sock in replies:
            if sock is not None:
                sock.close()


def _events(selector, sock, events, handler):
    if sock in selector.get_map():
        if events:
            selector.modify(sock, events, handler)
        else:
            selector.unregister(sock)
    elif events:
        selector.register(sock, events, handler)


@dataclass
class _Side:
    socket: socket.socket
    pending: bytes = b""
    reading: bool = True


class _Stream:
    """Copy a TCP pair with one bounded buffer per direction until local EOF."""

    def __init__(self, selector, left, right, streams):
        self.selector = selector
        self.sides = (_Side(left), _Side(right))
        self.streams = streams
        streams.add(self)
        self._update()

    def _update(self):
        for source, target in (self.sides, self.sides[::-1]):
            events = 0
            if source.reading and not target.pending:
                events |= _READ
            if source.pending:
                events |= _WRITE
            _events(
                self.selector,
                source.socket,
                events,
                partial(self._copy, source, target),
            )

    def _copy(self, source, target, events):
        if self not in self.streams:
            return
        try:
            if events & _WRITE:
                try:
                    sent = source.socket.send(source.pending, socket.MSG_DONTWAIT)
                    source.pending = source.pending[sent:]
                except BlockingIOError:
                    pass
            if events & _READ:
                try:
                    packet = source.socket.recv(_CHUNK, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    pass
                else:
                    if packet:
                        target.pending = packet
                    else:
                        source.reading = False
                        target.socket.shutdown(socket.SHUT_WR)
                        if source is self.sides[0]:
                            # Drain buffered bytes without waiting for a remote FIN.
                            target.reading = False
        except OSError:
            self.close()
            return
        if any(side.reading or side.pending for side in self.sides):
            self._update()
        else:
            self.close()

    def close(self):
        self.streams.remove(self)
        for side in self.sides:
            _events(self.selector, side.socket, 0, None)
            side.socket.close()


class _Datagrams:
    def __init__(self, selector, local, remote):
        self.local = local
        self.remote = remote
        self.peer = None
        selector.register(local, _READ, self._out)
        selector.register(remote, _READ, self._in)

    def _out(self, _events):
        try:
            packet, self.peer = self.local.recvfrom(_CHUNK, socket.MSG_DONTWAIT)
            self.remote.send(packet, socket.MSG_DONTWAIT)
        except OSError:
            # Dropping a datagram preserves progress under congestion or ICMP.
            pass

    def _in(self, _events):
        try:
            packet = self.remote.recv(_CHUNK, socket.MSG_DONTWAIT)
            if self.peer is not None:
                self.local.sendto(packet, socket.MSG_DONTWAIT, self.peer)
        except OSError:
            pass


class _Relay:
    def __init__(self, selector, channel, listeners, endpoints):
        self.selector = selector
        self.channel = channel
        self.requests = deque()
        self.pending = {}
        self.streams = set()
        self.datagrams = []
        self.token = 0
        selector.register(channel, _READ, self._exchange)
        for index, (listener, endpoint) in enumerate(
            zip(listeners, endpoints, strict=True)
        ):
            if endpoint.protocol == "udp":
                self._listen_udp(index, listener)
            else:
                selector.register(
                    listener, _READ, partial(self._accept, index, listener)
                )

    def _listen_udp(self, index, listener):
        def request(_events):
            # Leave the triggering datagram queued for the connected socket.
            self.selector.unregister(listener)
            self._request(index, listener, stream=False)

        self.selector.register(listener, _READ, request)

    def _request(self, index, sock, *, stream):
        self.token += 1
        self.pending[self.token] = sock, stream, index
        self.requests.append(_REQUEST.pack(self.token, index))
        _events(self.selector, self.channel, _READ | _WRITE, self._exchange)

    def _accept(self, index, listener, _events):
        try:
            sock, _ = listener.accept()
        except BlockingIOError:
            return
        if len(self.pending) + len(self.streams) >= _MAX_STREAMS:
            sock.close()
        else:
            self._request(index, sock, stream=True)

    def _exchange(self, events):
        if events & _READ:
            try:
                message, fds, flags, _ = socket.recv_fds(
                    self.channel, _REPLY.size, 1, socket.MSG_CMSG_CLOEXEC
                )
            except BlockingIOError:
                pass
            else:
                self._pair(message, fds, flags)

        if events & _WRITE and self.requests:
            try:
                self.channel.send(self.requests[0])
            except BlockingIOError:
                pass
            except (BrokenPipeError, ConnectionResetError) as error:
                raise netns._StopHelper(
                    "outer half closed the socket broker"
                ) from error
            else:
                self.requests.popleft()
        _events(
            self.selector,
            self.channel,
            _READ | (_WRITE if self.requests else 0),
            self._exchange,
        )

    def _pair(self, message, fds, flags):
        try:
            if not message:
                raise netns._StopHelper("outer half closed the socket broker")
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ValueError("truncated socket broker reply")
            (token,) = _REPLY.unpack(message)
            if token not in self.pending:
                raise ValueError("unknown socket broker reply")
            local, stream, index = self.pending.pop(token)
            if not fds:
                if stream:
                    local.close()
                else:
                    # Discard only the failed datagram. A new one may retry.
                    try:
                        local.recv(1, socket.MSG_DONTWAIT)
                    except BlockingIOError:
                        pass
                    self._listen_udp(index, local)
                return
            remote = socket.socket(fileno=fds.pop())
            remote.setblocking(True)
            if stream:
                _Stream(self.selector, local, remote, self.streams)
            else:
                self.datagrams.append(remote)
                _Datagrams(self.selector, local, remote)
        finally:
            for fd in fds:
                os.close(fd)

    def close(self):
        for sock, stream, _ in self.pending.values():
            if stream:
                sock.close()
        for stream in list(self.streams):
            stream.close()
        for sock in self.datagrams:
            sock.close()


def _feed(process, channel, config, signals):
    """Close OpenVPN's stdin after feeding it, including on shutdown."""
    with process.stdin as stdin:
        os.set_blocking(stdin.fileno(), False)
        pending = memoryview(config)
        while pending:
            signals.check()
            readers, writers, _ = select.select([channel], [stdin], [], _POLL_INTERVAL)
            if readers:
                raise netns._StopHelper("outer half closed the socket broker")
            if writers:
                try:
                    pending = pending[os.write(stdin.fileno(), pending) :]
                except BlockingIOError:
                    pass


def _copy(channel, listeners, endpoints, watch, signals):
    with selectors.DefaultSelector() as selector:
        relay = _Relay(selector, channel, listeners, endpoints)
        try:
            fd = watch.fileno()
            if fd is not None:
                selector.register(fd, _READ)
            while True:
                signals.check()
                if fd is None and not watch.alive():
                    return "OpenVPN exited"
                events = selector.select(_POLL_INTERVAL)
                signals.check()
                if any(key.fd == fd for key, _ in events):
                    return "OpenVPN exited"
                for key, mask in events:
                    key.data(mask)
        finally:
            relay.close()


def _stop_openvpn(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
    process.wait()


def _inner(channel, ready, argv, config, endpoints, signals, env):
    with ExitStack() as resources:
        signals.check()
        netns._unshare()
        ipv6 = Path("/proc/sys/net/ipv6")
        if ipv6.is_dir():
            (ipv6 / "conf/all/disable_ipv6").write_text("1\n", encoding="ascii")
        _lo_up()
        listeners = [
            resources.enter_context(_bind_endpoint(endpoint)) for endpoint in endpoints
        ]
        signals.check()
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=2, env=env)
        resources.callback(_stop_openvpn, process)
        try:
            _feed(process, channel, config, signals)
        finally:
            config[:] = bytes(len(config))
        signals.check()
        if select.select([channel], [], [], 0)[0]:
            raise netns._StopHelper("outer half closed the socket broker")
        own_start = netns.process_start(os.getpid(), env)
        if own_start is None:
            raise ValueError("cannot read the helper's process start time")
        vpn_start = netns.process_start(process.pid, env)
        if vpn_start is None:
            return "OpenVPN exited"
        watch = resources.enter_context(
            closing(netns.Watch(process.pid, vpn_start, env))
        )
        netns._write_ready(ready, own_start)
        return _copy(channel, listeners, endpoints, watch, signals)


def _run_half(run):
    code = 0
    try:
        reason = run()
    except netns._StopHelper as stop:
        reason = str(stop)
    except (OSError, ValueError, struct.error, ActionFailed) as error:
        reason = " ".join(str(error).splitlines())
        code = 1
    return code, reason


def _ended(side, reason):
    print(
        f"OpenVPN namespace {side} half ended: {reason}.", file=sys.stderr, flush=True
    )


def agent_namespace_openvpn(ctx) -> None:
    ready = _arguments(ctx.args)
    env = ctx.env
    if netns._standin(env):
        print(
            "The namespace helper does not run under the test switch.", file=sys.stderr
        )
        raise SystemExit(1)
    argv, config, endpoints = _settings(sys.stdin)
    if sys.platform != "linux":
        raise ActionFailed(Problem("start-failed", "Namespace mode needs Linux."))
    if paths.test_enabled(env):
        paths._inside_home(ready.parent, Path(env["HOME"]))
    paths.private_dir(ready.parent)

    with ExitStack() as resources:
        signals = _Signals(resources)
        outer, inner = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        resources.enter_context(outer)
        resources.enter_context(inner)
        outer.setblocking(False)
        inner.setblocking(False)
        pid = os.fork()
        if pid == 0:
            outer.close()
            code = 1
            try:
                code, reason = _run_half(
                    lambda: _inner(inner, ready, argv, config, endpoints, signals, env),
                )
                _ended("inner", reason)
            finally:
                inner.close()
                os._exit(code)
        inner.close()
        config[:] = bytes(len(config))
        try:
            code, reason = _run_half(lambda: _broker(outer, endpoints, signals))
        finally:
            outer.close()
            _, status = os.waitpid(pid, 0)
        _ended("outer", reason)
        if code or status:
            raise SystemExit(1)
