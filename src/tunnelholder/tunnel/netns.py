"""Create, join, and inspect the private network namespaces of VPN tunnels."""

import ctypes
import errno
import fcntl
import ipaddress
import json
import os
import platform
import select
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from contextlib import ExitStack, closing, suppress
from pathlib import Path

from .. import names, paths
from ..errors import ActionFailed, ConfigError, Problem
from ..holder.records import _open_process, _read_process, _start_time
from . import vpn_dns

_CLONE_NEWUSER = 0x10000000
_CLONE_NEWNET = 0x40000000
_TUN = Path("/dev/net/tun")
_TUNSETIFF = (
    0x800454CA if platform.machine().startswith(("ppc", "powerpc")) else 0x400454CA
)
_IFF_TUN = 0x0001
_IFF_NO_PI = 0x1000
_IFF_UP = 0x0001
_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_SIOCSIFADDR = 0x8916
_SIOCSIFNETMASK = 0x891C
_SIOCSIFMTU = 0x8922
_SIOCADDRT = 0x890B
_SIOCDELRT = 0x890C
_RTF_UP = 0x0001
_RTF_HOST = 0x0004
_HOST_MASK = "255.255.255.255"
_PROBE_LIMIT = 10
# Ask a VPN's DNS servers only once the destinations had time to answer.
_DNS_DELAY = 1
_DNS_INTERVAL = 2
_DNS_SERVERS = 4


def _standin(env: Mapping[str, str]) -> bool:
    return paths.test_enabled(env) and not paths.test_netns_real(env)


def _test_command(env: Mapping[str, str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["netns", *args], env=env, capture_output=True, text=True, check=False
    )


def _libc_call(name: str, *args: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if getattr(libc, name)(*args) == -1:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def _unshare() -> None:
    uid, gid = os.getuid(), os.getgid()
    flags = _CLONE_NEWUSER | _CLONE_NEWNET
    try:
        if hasattr(os, "unshare"):
            os.unshare(flags)
        else:
            _libc_call("unshare", flags)
    except OSError as error:
        raise OSError(f"unshare: {error.strerror}") from error
    for name, value in (
        ("setgroups", "deny"),
        ("uid_map", f"0 {uid} 1\n"),
        ("gid_map", f"0 {gid} 1\n"),
    ):
        try:
            Path("/proc/self", name).write_text(value, encoding="ascii")
        except OSError as error:
            raise OSError(f"{name}: {error.strerror}") from error


def _ifreq(device: str, payload: bytes = b"") -> bytes:
    return struct.pack("16s24s", device.encode("ascii"), payload)


def _tun_open(device: str) -> int:
    try:
        fd = os.open(_TUN, os.O_RDWR | os.O_NONBLOCK)
    except OSError as error:
        raise OSError(f"open {_TUN}: {error.strerror}") from error
    try:
        fcntl.ioctl(
            fd, _TUNSETIFF, _ifreq(device, struct.pack("H", _IFF_TUN | _IFF_NO_PI))
        )
    except OSError as error:
        os.close(fd)
        raise OSError(f"TUNSETIFF: {error.strerror}") from error
    return fd


def _child_result(work: Callable[[], dict | None], timeout: float) -> dict | None:
    """Read one JSON reply and reap the child, including on timeout."""
    read_fd, write_fd = os.pipe()
    parent = os.getpid()
    try:
        pid = os.fork()
    except BaseException:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:
        try:
            os.close(read_fd)
            # PR_SET_PDEATHSIG covers the case where the parent itself is killed.
            _libc_call("prctl", 1, signal.SIGKILL, 0, 0, 0)
            if os.getppid() != parent:
                os._exit(1)
            with os.fdopen(write_fd, "w", encoding="utf-8") as stream:
                json.dump(work(), stream)
        except BaseException:
            os._exit(1)
        os._exit(0)

    os.close(write_fd)
    deadline = time.monotonic() + timeout
    result = bytearray()
    finished = False
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(read_fd, selectors.EVENT_READ)
            while (remaining := deadline - time.monotonic()) > 0:
                if not selector.select(remaining):
                    break
                block = os.read(read_fd, 65536)
                if not block:
                    finished = True
                    return json.loads(result) if result else None
                result.extend(block)
        return None
    finally:
        os.close(read_fd)
        if not finished:
            # An unreaped child's PID cannot be reused.
            os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


def _capability_result(reason: str | None = None, detail: str | None = None) -> dict:
    return {"available": reason is None, "reason": reason, "detail": detail}


def _probe_capability() -> dict:
    try:
        _unshare()
    except OSError as error:
        return _capability_result("userns-denied", str(error))
    try:
        os.close(_tun_open("th-probe"))
    except OSError as error:
        return _capability_result("tun-denied", str(error))
    return _capability_result()


def capability(env: Mapping[str, str] = os.environ) -> dict:
    if _standin(env):
        return json.loads(_test_command(env, "capability").stdout)
    if sys.platform != "linux":
        return _capability_result("unsupported-platform", "namespace mode needs Linux")
    try:
        _TUN.stat()
    except FileNotFoundError:
        return _capability_result("tun-missing", f"{_TUN} does not exist")
    except OSError as error:
        return _capability_result("tun-denied", f"stat {_TUN}: {error.strerror}")

    return _child_result(_probe_capability, 5) or _capability_result(
        "userns-denied", "the test did not finish"
    )


def ready_path(name: str, env: Mapping[str, str] = os.environ) -> Path:
    return paths.state_dir(env) / "tunnels" / f"{name}.helper"


def _ready_object(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read_ready(path: Path, env: Mapping[str, str] = os.environ) -> dict | None:
    """Read the ready file through the descriptor whose ownership and mode we check."""
    try:
        try:
            fd = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
            )
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.getuid()
            ):
                raise ValueError("expected a regular mode 600 file owned by the user")
            ready = json.load(stream, object_pairs_hook=_ready_object)
        if (
            not isinstance(ready, dict)
            or ready.keys() != {"pid", "pid_start"}
            or type(ready["pid"]) is not int
            or ready["pid"] <= 0
            or not isinstance(ready["pid_start"], str)
            or not ready["pid_start"].isascii()
            or not ready["pid_start"].isdigit()
        ):
            raise ValueError("invalid PID or start time")
        return ready
    except (OSError, ValueError, RecursionError) as error:
        raise ActionFailed(
            Problem("start-failed", f"Cannot read namespace ready file {str(path)!r}.")
        ) from error


def _process_stat(pid: int, env: Mapping[str, str]) -> tuple[bytes, str] | None:
    if type(pid) is not int or pid <= 0:
        return None
    try:
        fd = _open_process(paths.proc_root(env) / str(pid))
        try:
            # The command name can contain spaces and parentheses.
            _, closing, tail = _read_process(fd, "stat").rpartition(b")")
            fields = tail.split()
            if closing and len(fields) >= 20 and fields[19].isdigit():
                return fields[0], fields[19].decode("ascii")
            return None
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def process_start(pid: int, env: Mapping[str, str] = os.environ) -> str | None:
    info = _process_stat(pid, env)
    return info[1] if info else None


def join(pid: int, pid_start: str, env: Mapping[str, str] = os.environ) -> None:
    try:
        if _standin(env):
            result = _test_command(env, "join", str(pid), pid_start)
            if result.returncode:
                raise OSError(result.stderr.strip() or "process or namespace is gone")
            return
        if sys.platform != "linux" or type(pid) is not int or pid <= 0:
            raise ValueError("expected a Linux process")
        with ExitStack() as resources:
            process = _open_process(paths.proc_root(env) / str(pid))
            resources.callback(os.close, process)
            user = os.open("ns/user", os.O_RDONLY, dir_fd=process)
            resources.callback(os.close, user)
            net = os.open("ns/net", os.O_RDONLY, dir_fd=process)
            resources.callback(os.close, net)
            if _start_time(process) != pid_start:
                raise ValueError("process identity changed")
            for fd, kind in ((user, _CLONE_NEWUSER), (net, _CLONE_NEWNET)):
                if hasattr(os, "setns"):
                    os.setns(fd, kind)
                else:
                    _libc_call("setns", fd, kind)
    except (OSError, ValueError) as error:
        raise ActionFailed(
            Problem(
                "namespace-join", f"Cannot join namespaces of process {pid}: {error}."
            )
        ) from error


class Watch:
    """Watch a process by descriptor when possible and by its start time otherwise."""

    def __init__(
        self, pid: int, pid_start: str, env: Mapping[str, str] = os.environ
    ) -> None:
        self.pid = pid
        self.pid_start = pid_start
        self.env = env
        self._fd = None
        if not _standin(env) and hasattr(os, "pidfd_open") and self.alive():
            try:
                fd = os.pidfd_open(pid)
            except (OSError, OverflowError):
                return
            if self.alive():
                self._fd = fd
            else:
                os.close(fd)

    def fileno(self) -> int | None:
        return self._fd

    def alive(self) -> bool:
        info = _process_stat(self.pid, self.env)
        return (
            info is not None
            and info[0] not in (b"Z", b"X")
            and info[1] == self.pid_start
        )

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


def _route_table(table: str, addresses: list[str]) -> tuple[dict, list[str]]:
    """Find the longest matching up route for each address."""
    entries = []
    defaults = []
    for row in table.splitlines()[1:]:
        device, destination, _, flags, _, _, _, mask, *_ = row.split()
        if int(flags, 16) & _RTF_UP:
            target = int.from_bytes(struct.pack("=I", int(destination, 16)), "big")
            netmask = int.from_bytes(struct.pack("=I", int(mask, 16)), "big")
            entries.append((device, target, netmask))
            if target == netmask == 0:
                defaults.append(device)

    routes = {}
    for address in addresses:
        target = int(ipaddress.IPv4Address(address))
        best = max(
            (entry for entry in entries if target & entry[2] == entry[1]),
            key=lambda entry: entry[2].bit_count(),
            default=None,
        )
        routes[address] = {
            "dev": best[0] if best else None,
            "host": best is not None and best[2] == 0xFFFFFFFF,
        }
    return routes, defaults


def _dns_servers(table: str, device: str, addresses: list[str]) -> list[str]:
    """Find the host routes that belong to no destination.

    The helper adds one for each DNS server of the VPN, and the start removes those
    of servers that stay silent. So a server found later answered in this session.
    """
    servers = []
    for row in table.splitlines()[1:]:
        name, destination, _, flags, _, _, _, mask, *_ = row.split()
        if name == device and int(flags, 16) & _RTF_UP and int(mask, 16) == 0xFFFFFFFF:
            address = socket.inet_ntoa(struct.pack("=I", int(destination, 16)))
            if address not in addresses:
                servers.append(address)
    return servers


def _probe(
    probes: list, servers: list[str], name: str, *, starting: bool = False
) -> tuple[list[dict], set[str], bool]:
    """Probe destinations and, if they stay silent, ask the VPN's DNS servers.

    Return the TCP results, the servers that answered and whether any was asked.
    A start asks every server at once and waits for each of them.
    """
    results = [
        {"address": address, "port": port, "ok": False} for address, port in probes
    ]
    answered = set()
    began = time.monotonic()
    deadline = began + _PROBE_LIMIT
    next_query = began + (0 if starting or not probes else _DNS_DELAY)
    asked = False
    with ExitStack() as sockets, selectors.DefaultSelector() as selector:
        clients = {}
        for server in servers:
            identifier, query = vpn_dns.liveness_query(name)
            client = sockets.enter_context(
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            )
            client.setblocking(False)
            with suppress(OSError):
                client.connect((server, 53))
                clients[server] = client, identifier, query
                selector.register(client, selectors.EVENT_READ, server)
        for result in results:
            try:
                address = str(ipaddress.IPv4Address(result["address"]))
                client = sockets.enter_context(socket.socket(socket.AF_INET))
                client.setblocking(False)
                code = client.connect_ex((address, result["port"]))
            except (OSError, ValueError):
                continue
            if code == errno.EINPROGRESS:
                selector.register(client, selectors.EVENT_WRITE, result)
            elif code == 0:
                result["ok"] = True
            elif code == errno.ECONNREFUSED:
                result["refused"] = True

        while (now := time.monotonic()) < deadline:
            silent = clients.keys() - answered
            waiting = len(selector.get_map()) > len(clients)
            if starting:
                wanted = silent
            else:
                proven = answered or any(r["ok"] or r.get("refused") for r in results)
                wanted = set() if proven else silent
            if not waiting and not wanted:
                break
            if wanted and now >= next_query:
                asked = True
                next_query = now + _DNS_INTERVAL
                for server in wanted:
                    client, _, query = clients[server]
                    try:
                        client.send(query)
                    except ConnectionRefusedError:
                        answered.add(server)
                    except OSError:
                        pass
                continue
            until = min(deadline, next_query) if wanted else deadline
            for key, _ in selector.select(until - now):
                client = key.fileobj
                if isinstance(key.data, str):
                    try:
                        packet = client.recv(4096)
                    except ConnectionRefusedError:
                        # Only the server or a router beyond the tunnel sends this.
                        answered.add(key.data)
                    except OSError:
                        pass
                    else:
                        if vpn_dns.answers_query(packet, clients[key.data][1]):
                            answered.add(key.data)
                    continue
                selector.unregister(client)
                code = client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                key.data["ok"] = code == 0
                if code == errno.ECONNREFUSED:
                    key.data["refused"] = True
    return results, answered, asked


def inspect(
    pid: int,
    pid_start: str,
    device: str,
    addresses: list[str],
    probes: list,
    env: Mapping[str, str] = os.environ,
    *,
    dns_name: str | None = None,
    starting: bool = False,
) -> dict | None:
    """Read a namespace's routes and probe through it.

    With dns_name, the addresses must be all the tunnel's destinations. The reply's
    dns then says whether the VPN's DNS servers answered, if they had to be asked.
    """
    if _standin(env):
        command = ["inspect", str(pid), pid_start, device]
        if dns_name is not None:
            command.append("--dns")
        for address in addresses:
            command.extend(("--address", address))
        for address, port in probes:
            command.extend(("--probe", f"{address}:{port}"))
        result = _test_command(env, *command)
        return json.loads(result.stdout) if result.returncode == 0 else None

    if sys.platform != "linux":
        return None

    def read_namespace() -> dict | None:
        try:
            join(pid, pid_start, env)
        except ActionFailed:
            return None
        table = Path("/proc/net/route").read_text()
        routes, defaults = _route_table(table, addresses)
        devices = Path("/proc/net/dev").read_text().splitlines()[2:]
        servers = [] if dns_name is None else _dns_servers(table, device, addresses)
        results, answered, asked = _probe(
            probes, servers, dns_name or "", starting=starting
        )
        reply = {
            "device": any(line.partition(":")[0].strip() == device for line in devices),
            "routes": routes,
            "default": defaults,
            "probes": results,
        }
        if starting:
            _forget_dns(device, [item for item in servers if item not in answered])
        if answered:
            reply["dns"] = "answered"
        elif asked and not starting:
            if not any(item["ok"] or item.get("refused") for item in results):
                reply["dns"] = "silent"
        return reply

    return _child_result(read_namespace, _PROBE_LIMIT + 5)


def _sockaddr_in(address: str) -> bytes:
    return struct.pack("HH4s8x", socket.AF_INET, 0, socket.inet_aton(address))


class _SockAddr(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 16)]


class _RtEntry(ctypes.Structure):
    # Native struct rtentry from Linux's net/route.h.
    _fields_ = [
        ("rt_pad1", ctypes.c_ulong),
        ("rt_dst", _SockAddr),
        ("rt_gateway", _SockAddr),
        ("rt_genmask", _SockAddr),
        ("rt_flags", ctypes.c_ushort),
        ("rt_pad2", ctypes.c_short),
        ("rt_pad3", ctypes.c_ulong),
        ("rt_pad4", ctypes.c_void_p),
        ("rt_metric", ctypes.c_short),
        ("rt_dev", ctypes.c_char_p),
        ("rt_mtu", ctypes.c_ulong),
        ("rt_window", ctypes.c_ulong),
        ("rt_irtt", ctypes.c_ushort),
    ]


def _host_route(
    control: socket.socket, device: str, address: str, request: int = _SIOCADDRT
) -> None:
    route = _RtEntry()
    # Copy all 16 bytes, including the zero bytes in the family and port.
    route.rt_dst.data[:] = _sockaddr_in(address)
    route.rt_genmask.data[:] = _sockaddr_in(_HOST_MASK)
    route.rt_flags = _RTF_UP | _RTF_HOST
    route.rt_dev = device.encode("ascii")
    fcntl.ioctl(control, request, bytes(route))


def _forget_dns(device: str, servers: list[str]) -> None:
    """Drop the routes of DNS servers that gave no evidence at the start."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        for server in servers:
            with suppress(OSError):
                _host_route(control, device, server, _SIOCDELRT)


def _vpn_dns(env: Mapping[str, str], address: str, routes: list[str]) -> list[str]:
    """Read the VPN's DNS servers, leaving out unusable and already routed ones."""
    servers = []
    for item in env.get("INTERNAL_IP4_DNS", "").split():
        try:
            server = ipaddress.IPv4Address(item)
        except ipaddress.AddressValueError:
            continue
        text = str(server)
        if vpn_dns.safe_address(server) and text not in {address, *routes, *servers}:
            servers.append(text)
    return servers[:_DNS_SERVERS]


def _configure(
    device: str, address: str, mtu: int, routes: list[str], servers: list[str]
) -> None:
    # The control socket belongs to the network namespace where it was created.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        fcntl.ioctl(control, _SIOCSIFADDR, _ifreq(device, _sockaddr_in(address)))
        fcntl.ioctl(control, _SIOCSIFNETMASK, _ifreq(device, _sockaddr_in(_HOST_MASK)))
        fcntl.ioctl(control, _SIOCSIFMTU, _ifreq(device, struct.pack("i", mtu)))
        for name in (device, "lo"):
            flags = fcntl.ioctl(control, _SIOCGIFFLAGS, _ifreq(name))
            up = struct.unpack_from("H", flags, 16)[0] | _IFF_UP
            fcntl.ioctl(control, _SIOCSIFFLAGS, _ifreq(name, struct.pack("H", up)))
        for route in routes:
            _host_route(control, device, route)
        for server in servers:
            # These only serve as evidence, so a refusal must not stop the VPN.
            with suppress(OSError):
                _host_route(control, device, server)


def _write_ready(path: Path, pid_start: str) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="ascii", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"pid": os.getpid(), "pid_start": pid_start}, stream)
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _pump(vpn: socket.socket, tun: int, watch: Watch) -> str:
    pidfd = watch.fileno()
    readers = [vpn, tun] if pidfd is None else [vpn, tun, pidfd]
    next_check = time.monotonic()
    while True:
        now = time.monotonic()
        if pidfd is None and now >= next_check:
            if not watch.alive():
                return "OpenConnect exited"
            next_check = now + 1
        timeout = None if pidfd is not None else max(0, next_check - now)
        ready, _, _ = select.select(readers, [], [], timeout)
        if pidfd in ready:
            return "OpenConnect exited"
        if vpn in ready:
            for _ in range(64):
                try:
                    packet = vpn.recv(65536, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    break
                if packet:
                    try:
                        os.write(tun, packet)
                    except BlockingIOError:
                        pass
        if tun in ready:
            for _ in range(64):
                try:
                    packet = os.read(tun, 65536)
                except BlockingIOError:
                    break
                if not packet:
                    return "the tun device closed"
                try:
                    vpn.send(packet, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    pass
                except OSError as error:
                    return f"send to VPNFD failed: {error.strerror}"


def _helper_arguments(args) -> tuple[Path, list[str]]:
    problems = names.name_problems("tunnel", args.name)
    problems.extend(names.interface_problems(args.device or ""))
    ready = Path(args.ready or "")
    if not ready.is_absolute():
        problems.append("The ready file must be an absolute path.")
    if not args.address:
        problems.append("At least one IPv4 address is required.")
    for address in args.address:
        try:
            ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError:
            problems.append(f"Expected a dotted IPv4 address, got {address!r}.")
    if problems:
        raise ConfigError(Problem("invalid-agent-input", " ".join(problems)))
    return ready, list(dict.fromkeys(args.address))


def _helper_integer(env: Mapping[str, str], key: str, low: int, high: int) -> int:
    value = env.get(key, "")
    if value.isascii() and value.isdecimal():
        try:
            number = int(value)
        except ValueError:
            pass
        else:
            if low <= number <= high:
                return number
    raise ValueError(f"{key} must be an integer from {low} to {high}")


class _StopHelper(Exception):
    pass


def _end_helper(sig: int, _frame) -> None:
    raise _StopHelper(signal.Signals(sig).name)


def agent_namespace(ctx) -> None:
    ready, routes = _helper_arguments(ctx.args)
    env = ctx.env
    if _standin(env):
        print(
            "The namespace helper does not run under the test switch.", file=sys.stderr
        )
        raise SystemExit(1)

    try:
        pid = _helper_integer(env, "VPNPID", 1, 2**31 - 1)
        fd = _helper_integer(env, "VPNFD", 0, 2**31 - 1)
        try:
            address = str(ipaddress.IPv4Address(env.get("INTERNAL_IP4_ADDRESS", "")))
        except ipaddress.AddressValueError as error:
            raise ValueError(
                "INTERNAL_IP4_ADDRESS must be a dotted IPv4 address"
            ) from error
        mtu = _helper_integer(env, "INTERNAL_IP4_MTU", 68, 65535)
        with ExitStack() as resources:
            try:
                vpn = resources.enter_context(socket.socket(fileno=fd))
                if (
                    vpn.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                    != socket.SOCK_DGRAM
                ):
                    raise ValueError("expected a datagram socket")
            except (OSError, ValueError) as error:
                raise ValueError(
                    f"VPNFD must be an open datagram socket ({error})"
                ) from error
            if sys.platform != "linux":
                raise ValueError("namespace mode needs Linux")
            pid_start = process_start(pid, env)
            if pid_start is None:
                raise ValueError("VPNPID must identify a live process")
            watch = resources.enter_context(closing(Watch(pid, pid_start, env)))
            if not watch.alive():
                raise ValueError("VPNPID must identify a live process")
            if paths.test_enabled(env):
                paths._inside_home(ready.parent, Path(env["HOME"]))
            paths.private_dir(ready.parent)

            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                previous = signal.signal(sig, _end_helper)
                resources.callback(signal.signal, sig, previous)
            _unshare()
            ipv6 = Path("/proc/sys/net/ipv6")
            if ipv6.is_dir():
                (ipv6 / "conf/all/disable_ipv6").write_text("1\n", encoding="ascii")
            tun = _tun_open(ctx.args.device)
            resources.callback(os.close, tun)
            servers = _vpn_dns(env, address, routes)
            _configure(ctx.args.device, address, mtu, routes, servers)
            own_start = process_start(os.getpid(), env)
            if own_start is None:
                raise ValueError("cannot read the helper's process start time")
            _write_ready(ready, own_start)
            print(
                f"Namespace ready: device {ctx.args.device}, "
                f"{len(routes)} host routes, MTU {mtu}.",
                file=sys.stderr,
                flush=True,
            )
            reason = _pump(vpn, tun, watch)
    except _StopHelper as stop:
        reason = str(stop)
    except (OSError, ValueError, ActionFailed) as error:
        detail = " ".join(str(error).splitlines())
        raise ActionFailed(
            Problem("start-failed", f"Namespace helper: {detail}.")
        ) from error

    print(f"Namespace helper ended: {reason}.", file=sys.stderr, flush=True)
