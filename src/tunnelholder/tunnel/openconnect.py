"""Start, stop and observe OpenConnect tunnels on a holder."""

import json
import os
import pwd
import re
import shlex
import signal
import socket
import stat
import subprocess
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from fcntl import LOCK_EX, LOCK_NB, flock
from functools import partial
from ipaddress import IPv4Address
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit

from .. import names, output, paths, run
from ..config.schema import OPENCONNECT_KINDS, VPN_KINDS
from ..errors import ActionFailed, Problem
from ..holder import records
from . import login, netns, vpn_dns, vpn_hook, vpn_hosts
from . import probes as tcp
from .handoff import _POLL, _signals

_TUNNEL_PREFIXES = ("tun", "vpn-", "tailscale", "th-")
_TERM = (signal.SIGTERM,)
_OPENCONNECT_DIRS = ("/usr/sbin", "/usr/local/sbin", "/usr/bin")
_NAMESPACE_FIXES = {
    "userns-denied": "Ask an administrator to allow unprivileged user namespaces "
    "(user.max_user_namespaces above 0; on Ubuntu 24.04 or later, "
    "kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.",
    "tun-missing": "Ask an administrator to load the tun module so that "
    "/dev/net/tun exists, or use another holder.",
    "tun-denied": "Ask an administrator to allow /dev/net/tun in user namespaces "
    "(mode 0666; on Ubuntu 24.04 or later, "
    "kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.",
    "unsupported-platform": 'Use a Linux holder for vpn_mode = "namespace".',
}
Env = Mapping[str, str]


def _failure(code: str, message: str) -> ActionFailed:
    return ActionFailed(Problem(code, message))


def _program(name: str, env: Env, *directories: str | Path) -> Path:
    found = run.find_program(name, before_path=directories, env=env)
    if found is None:
        raise ActionFailed(
            Problem(
                "missing-program", f"Program {name!r} was not found.", "Run th doctor."
            )
        )
    try:
        executable = Path(found).resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise _failure("missing-program", f"Cannot resolve {name!r}.") from error
    if paths.test_enabled(env) and not executable.is_relative_to(
        paths._home(env).resolve() / "bin"
    ):
        raise _failure(
            "test-program", f"Test program {name!r} must be inside HOME/bin."
        )
    return executable


def _addresses(host: str, env: Env) -> tuple[str, ...]:
    flags = socket.AI_NUMERICHOST if paths.test_enabled(env) else 0
    try:
        addresses = socket.getaddrinfo(
            host, None, socket.AF_INET, socket.SOCK_STREAM, flags=flags
        )
    except OSError:
        return ()
    return tuple(dict.fromkeys(info[4][0] for info in addresses))


def _require_visible_proc(env: Env) -> None:
    try:
        with (paths.proc_root(env) / "1/stat").open("rb") as stream:
            stream.read(1)
    except OSError as error:
        raise _failure(
            "proc-hidden",
            "Cannot read the root process's /proc/1/stat. "
            "Check the procfs hidepid setting.",
        ) from error


def _ip(
    env: Env, *args: str, absent: tuple[bytes, ...] = (), timeout: float = 10
) -> str:
    try:
        result = run.run(
            ["ip", *args],
            timeout=timeout,
            env={**env, "LC_ALL": "C"},
            check=False,
            text=False,
        )
    except OSError as error:
        raise _failure("ip-failed", f"Cannot run ip {shlex.join(args)}.") from error
    if not result.returncode:
        return os.fsdecode(result.stdout)
    if absent and result.returncode in (1, 2):
        error = result.stderr.lower()
        if any(reason in error for reason in absent):
            return ""
    raise _failure(
        "ip-failed", f"ip {shlex.join(args)} exited with code {result.returncode}."
    )


def _devices(text: str) -> Iterator[str]:
    for line in text.splitlines():
        words = iter(line.split())
        for word in words:
            if word == "dev" and (device := next(words, None)) is not None:
                yield device


def _route_details(address: str, env: Env) -> str:
    return _ip(
        env,
        "route",
        "get",
        address,
        absent=(
            b"network is unreachable",
            b"network unreachable",
            b"host is unreachable",
            b"host unreachable",
            b"no route to host",
        ),
    )


def _route(address: str, env: Env) -> str | None:
    return next(_devices(_route_details(address, env)), None)


def _default_routes(env: Env) -> str:
    # BusyBox ignores "default" as a selector and lists every route.
    return _ip(env, "-4", "route", "show", "0.0.0.0/0")


def _default_devices(env: Env) -> list[str]:
    return list(_devices(_default_routes(env)))


def _link(device: str, env: Env, *, timeout: float = 10) -> bool:
    problems = names.interface_problems(device)
    if problems:
        raise _failure("interface-name", problems[0])
    return bool(
        _ip(
            env,
            "link",
            "show",
            "dev",
            device,
            absent=(
                b"does not exist",
                b"can't find device",
                b"cannot find device",
                b"no such device",
                b"not found",
            ),
            timeout=timeout,
        )
    )


def _live_record(
    record: records.TunnelRecord | None, env: Env
) -> records.TunnelRecord | None:
    if record is not None:
        match = records.match(record, env)
        if match.state == "mismatch":
            raise _failure(
                "process-mismatch",
                f"Tunnel {record['name']!r} has a process identity mismatch. "
                f"Inspect {match.path}.",
            )
        if match.state == "running":
            return record
    return None


def _other_interfaces(name: str, env: Env) -> set[str]:
    return {
        record["interface"]
        for record in records.list(env)
        if record["name"] != name
        and record["mode"] == "system"
        and records.match(record, env).state == "running"
    }


def _protected(device: str | None, other_interfaces: set[str]) -> bool:
    return device is not None and (
        device in other_interfaces or device.startswith(_TUNNEL_PREFIXES)
    )


def _host_key(host: str) -> str:
    return host.lower().removesuffix(".")


def _dns_name(host: str) -> bool:
    return bool(
        len(_host_key(host)) <= 253
        and re.fullmatch(vpn_hosts._NAME, host)
        and not re.fullmatch(vpn_hosts._NUMERIC_NAME, host)
    )


def _mapping_owner(record: records.TunnelRecord) -> str:
    return vpn_hosts.owner(
        os.getuid(), record["interface"], record["pid"], record["pid_start"]
    )


def _hosts_read(read, env: Env, *args, follow: bool = False):
    path = vpn_hook.hosts_path(env)
    try:
        # Only ordinary, unprivileged inspection may follow a system hosts link.
        if follow and not paths.test_enabled(env):
            path = Path(os.path.realpath(path, strict=True))
        return read(path, *args)
    except FileNotFoundError:
        if paths.test_enabled(env):
            return None
        raise _failure("hosts-file", f"Cannot find the hosts file at {path}.") from None
    except (OSError, ValueError, vpn_hosts._HostsError) as error:
        raise _failure(
            "hosts-file", f"Cannot read temporary entries in {path}."
        ) from error


def _managed_targets(
    hosts: Sequence[str], owner: str | None, env: Env
) -> dict[str, tuple[str, ...]]:
    if not any(_dns_name(host) for host in hosts):
        return _resolve_addresses(hosts, env)
    managed, before = _hosts_read(vpn_hosts.snapshot, env, follow=True) or ({}, None)
    unclaimed = (
        host
        for host in hosts
        if not (claim := managed.get(_host_key(host)))
        or host.lower() not in claim.spellings
    )
    resolved = _resolve_addresses(unclaimed, env)
    current, after = _hosts_read(vpn_hosts.snapshot, env, follow=True) or ({}, None)
    targets = {}
    for host in hosts:
        key = _host_key(host)
        entry = current.get(key) or managed.get(key)
        addresses = resolved.get(host, ())
        if not entry or not entry.covers(host, addresses):
            targets[host] = addresses
            continue
        if entry.identity[1] != owner:
            raise ActionFailed(
                Problem(
                    "hosts-conflict",
                    f"A temporary VPN hosts entry already claims {host!r}.",
                    "Stop the tunnel that owns the entry on this holder.",
                )
            )
        targets[host] = ()
    # A temporary entry could have appeared and disappeared between the scans.
    if before != after:
        raise _failure("hosts-file", "The hosts file changed during name resolution.")
    return targets


def _tunnel_link(device: str, env: Env) -> bool:
    # A tunnel with an arbitrary name may own a subnet, without an exact host route.
    data = _ip(env, "-j", "-d", "link", "show", "dev", device)
    try:
        (link,) = json.loads(data)
        if link["ifname"] != device:
            raise ValueError
        kind = link.get("linkinfo", {}).get("info_kind")
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise _failure("ip-failed", f"Cannot identify link {device!r}.") from error
    return kind in ("tun", "wireguard")


def _check_fallback_routes(
    targets: dict[str, tuple[str, ...]],
    interfaces: set[str],
    env: Env,
    *,
    gateway: str | None = None,
    old_device: str | None = None,
    skip_via: str | None = None,
) -> dict[str, str]:
    unique = {}
    for host, addresses in targets.items():
        for address in addresses:
            unique.setdefault(address, host)
    needed = {}
    for address, host in unique.items():
        if address == gateway:
            raise ActionFailed(
                Problem(
                    "route-loop",
                    f"{host} ({address}) is the VPN gateway.",
                    "Remove this address from the hosts routed through the VPN.",
                )
            )
        ip = IPv4Address(address)
        details = _route_details(address, env)
        current = next(_devices(details), None)
        if (
            not vpn_dns.safe_address(ip)
            or current == "lo"
            or details.startswith(("local ", "broadcast "))
        ):
            raise _failure(
                "route-conflict", f"{host} ({address}) is a local or unsafe address."
            )
        if skip_via is not None and current == skip_via:
            continue
        owns_route = (
            old_device is not None
            and current == old_device
            and current not in interfaces
        )
        if _protected(current, interfaces) and not owns_route:
            raise _failure(
                "route-conflict",
                f"{host} ({address}) already routes through {current!r}.",
            )
        exact = _ip(env, "-4", "route", "show", f"{address}/32")
        if exact.strip() and not (owns_route and set(_devices(exact)) == {current}):
            raise _failure(
                "route-conflict", f"{host} ({address}) already has a host route."
            )
        if skip_via is not None and current and _tunnel_link(current, env):
            raise _failure(
                "route-conflict",
                f"{host} ({address}) already routes through {current!r}.",
            )
        needed[address] = host
    return needed


def _unresolved(host: str) -> ActionFailed:
    return _failure(
        "host-unresolved", f"Cannot resolve {host!r} to IPv4 on the holder."
    )


def _check_start(
    body: dict, env: Env, *, preflight: bool = False
) -> tuple[records.TunnelRecord | None, dict[str, tuple[str, ...]]]:
    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    namespace = body["mode"] == "namespace"
    record = records.read(name, env)
    if record and record["mode"] != body["mode"]:
        if (other := _live_record(record, env)) is not None:
            mode = other["mode"]
            raise ActionFailed(
                Problem(
                    "tunnel-other-mode",
                    f"Tunnel {name!r} is running in {mode} mode on this holder.",
                    f"Run th tunnel down {name} first, "
                    "with --on and this holder's name.",
                )
            )
        _check_stale_mappings(record, env)
        record = None
    if preflight:
        if namespace:
            _program("openconnect", env, *_namespace_dirs(env))
            capability = netns.capability(env)
            if not capability["available"]:
                reason, detail = capability["reason"], capability["detail"]
                raise ActionFailed(
                    Problem(
                        "namespace-unavailable",
                        "Namespace mode is unavailable on this holder: "
                        f"{reason} ({detail}).",
                        _NAMESPACE_FIXES[reason],
                    )
                )
        else:
            _programs(env)
    if not namespace:
        _require_visible_proc(env)
    saved = record
    record = _live_record(record, env)
    if record and not body["replace"]:
        return record, {}
    if namespace:
        targets = {}
        for host in definition["hosts"]:
            addresses = _addresses(host, env)
            if not addresses:
                raise _unresolved(host)
            targets[host] = addresses
        return record, targets
    interfaces = _other_interfaces(name, env)
    old_device = record["interface"] if record else None
    if device in interfaces or (device != old_device and _link(device, env)):
        raise _failure(
            "interface-in-use",
            f"Interface {device!r} already exists without a matching "
            f"record for {name!r}.",
        )
    allow_dns = definition["kind"] in OPENCONNECT_KINDS
    if allow_dns:
        owner = (
            _mapping_owner(saved)
            if saved is not None and saved["record"] == 3
            else None
        )
        targets = _managed_targets(definition["hosts"], owner, env)
    else:
        targets = {host: _addresses(host, env) for host in definition["hosts"]}
    for host, addresses in targets.items():
        if not addresses and not (allow_dns and _dns_name(host)):
            raise _unresolved(host)
    if allow_dns and not all(targets.values()):
        vpn_hook._check_hosts_format(vpn_hook.hosts_path(env))
        _check_fallback_routes(targets, interfaces, env, old_device=old_device)
    else:
        for host, addresses in targets.items():
            for address in addresses:
                current = _route(address, env)
                if _protected(current, interfaces) and (
                    current != old_device or current in interfaces
                ):
                    raise _failure(
                        "route-conflict",
                        f"{host} ({address}) already routes through {current!r}.",
                    )
    return record, targets


def _programs(env: Env) -> tuple[Path, Path]:
    return (
        _program("openconnect", env, *_OPENCONNECT_DIRS),
        _program("vpn-slice", env, "/usr/local/bin", paths._home(env) / ".local/bin"),
    )


def _namespace_dirs(env: Env) -> tuple[str | Path, ...]:
    return (paths._home(env) / ".local/bin", *_OPENCONNECT_DIRS)


def preflight(body: dict, env: Env) -> tuple[bool, list[Problem]]:
    """Check VPN prerequisites before the client opens a login window."""
    if body["tunnel"]["kind"] not in VPN_KINDS:
        return False, []
    try:
        running, _ = _check_start(body, env, preflight=True)
    except ActionFailed as error:
        return False, list(error.problems)
    return running is not None, []


@contextmanager
def _change(env: Env) -> Iterator[Path]:
    """Serialize changes made by this holder account through route verification."""
    state = paths.private_dir(paths.state_dir(env))
    directory = paths.private_dir(state / "tunnels")
    try:
        descriptor = os.open(
            directory / ".lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
    except OSError as error:
        raise _failure(
            "tunnel-lock", f"Cannot open the tunnel lock in {directory}."
        ) from error
    with os.fdopen(descriptor, "rb") as lock:
        try:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise _failure("tunnel-lock", f"Invalid tunnel lock in {directory}.")
            interval = paths.lock_interval(_POLL, env)
            while True:
                try:
                    flock(lock, LOCK_EX | LOCK_NB)
                    break
                except BlockingIOError:
                    pass
                if run.output_hung_up():
                    raise _failure("interrupted", "Tunnel change interrupted.")
                time.sleep(interval)
        except OSError as error:
            raise _failure("tunnel-lock", f"Cannot lock {directory}.") from error
        if run.output_hung_up():
            raise _failure("interrupted", "Tunnel change interrupted.")
        yield directory


def _sudo(env: Env, *args: str, timeout: float = 120) -> None:
    try:
        run.run(
            ["sudo", *args],
            timeout=timeout,
            env=env,
            capture=args != ("-v",),
            text=False,
        )
    except OSError as error:
        raise _failure("sudo-failed", "Cannot run sudo on the holder.") from error


def _signal_stop(record: records.TunnelRecord, env: Env) -> None:
    name, pid = record["name"], record["pid"]
    running = _live_record(record, env)
    failure = None
    try:
        if running:
            if record["mode"] == "system":
                _sudo(env, "-n", "kill", "-INT", str(pid))
            elif paths.test_enabled(env) and not paths.test_netns_real(env):
                run.run(["kill", "-INT", str(pid)], timeout=10, env=env)
            else:
                os.kill(pid, signal.SIGINT)
    except (ActionFailed, OSError) as error:
        failure = error
    deadline = time.monotonic() + paths.wait_limit(10, env)
    while True:
        process_gone = records.match(record, env).state == "gone"
        if process_gone and records.helper_state(record, env) != "running":
            return
        remaining = deadline - time.monotonic()
        if (failure is not None and not process_gone) or remaining <= 0:
            raise _failure(
                "stop-failed",
                f"Could not stop {name!r} (PID {pid}). Inspect it by hand.",
            ) from failure
        time.sleep(min(0.1, remaining))


def _require_no_link(device: str, env: Env) -> None:
    if _link(device, env):
        raise _failure(
            "orphan-interface",
            f"Interface {device!r} remains without a matching tunnel process. "
            "Inspect it by hand.",
        )


def stop(name: str, env: Env) -> None:
    """Stop a recorded tunnel after rechecking the owner of its PID."""
    with _change(env):
        _stop_locked(name, records.read(name, env), env)


def _stop_locked(name: str, record: records.TunnelRecord | None, env: Env) -> None:
    running = _live_record(record, env)
    if record and record["mode"] == "namespace":
        _signal_stop(record, env)
        netns.ready_path(name, env).unlink(missing_ok=True)
    elif record or run.find_program("ip", env=env):
        if running:
            _sudo(env, "-v")
            _signal_stop(running, env)
        if record:
            _remove_mappings(record, env, validate_sudo=running is None)
        device = record["interface"] if record else names.interface_name(name)
        _require_no_link(device, env)
    if record:
        records.remove(name, env)
    output.note(f"Stopped {name!r}." if running else f"Tunnel {name!r} is not running.")


def _hosts_change(
    env: Env, action: str, *identities: str, mappings: dict | None = None
) -> None:
    verb = "publish" if action == "publish" else "remove"
    try:
        run.run(
            ["sudo", "-n", *vpn_hook.hosts_command(env, action, *identities)],
            timeout=10,
            env=env,
            input=json.dumps(mappings) if mappings is not None else None,
            stdin=subprocess.DEVNULL if mappings is None else None,
        )
    except (ActionFailed, OSError) as error:
        detail = f" {_said(error)}" if isinstance(error, ActionFailed) else ""
        raise _failure(
            "hosts-file", f"Cannot {verb} temporary VPN hosts entries.{detail}"
        ) from error


def _owned_mappings(record: records.TunnelRecord, env: Env) -> str | None:
    definition = record["definition"]
    if (
        record["record"] < 3
        or record["mode"] != "system"
        or definition.get("kind") not in OPENCONNECT_KINDS
        or not any(_dns_name(host) for host in definition.get("hosts", ()))
    ):
        return None
    owner = _mapping_owner(record)
    return owner if _hosts_read(vpn_hosts.present, env, owner, follow=True) else None


def _check_stale_mappings(record: records.TunnelRecord, env: Env) -> None:
    if _owned_mappings(record, env):
        name = record["name"]
        raise ActionFailed(
            Problem(
                "hosts-conflict",
                f"Tunnel {name!r} still owns temporary VPN hosts entries.",
                f"Run th tunnel down {name} first, with --on and this holder's name.",
            )
        )


def _remove_mappings(
    record: records.TunnelRecord, env: Env, *, validate_sudo: bool = False
) -> bool:
    owner = _owned_mappings(record, env)
    if not owner:
        return False
    if validate_sudo:
        _sudo(env, "-v")
    try:
        _hosts_change(env, "remove", owner)
    except ActionFailed:
        if _hosts_read(vpn_hosts.present, env, owner):
            raise
    if _hosts_read(vpn_hosts.present, env, owner):
        raise _failure("hosts-file", "Temporary VPN hosts entries remain.")
    return True


def _prepare_log(log: Path, resources: ExitStack) -> BinaryIO:
    try:
        fd = os.open(
            log,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        stream = resources.enter_context(os.fdopen(fd, "ab"))
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise _failure("tunnel-log", f"Expected a private regular log at {log}.")
        os.fchmod(stream.fileno(), 0o600)
        return stream
    except OSError as error:
        raise _failure("tunnel-log", f"Cannot prepare tunnel log {log}.") from error


def _check_pid_file(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise _failure("pid-file", f"Cannot inspect PID file {path}.") from error
    if not stat.S_ISREG(info.st_mode):
        raise _failure("pid-file", f"Expected a regular PID file at {path}.")


def _create_pid_file(path: Path) -> None:
    """Create an empty PID file that OpenConnect truncates and writes as root.

    A file it created itself would be root's, unreadable under a private umask.
    """
    try:
        path.unlink(missing_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except OSError as error:
        raise _failure("pid-file", f"Cannot create PID file {path}.") from error


def _said(error: ActionFailed) -> str:
    """Return a failed program's standard error on one line, or the problem."""
    stderr = getattr(error.__cause__, "stderr", None) or b""
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    printable = "".join(c if c.isprintable() else " " for c in stderr)
    text = " ".join(printable.split())[:300]
    return f"It said: {text}" if text else error.problems[0].message


def _verify(definition: dict, targets: dict[str, tuple[str, ...]], env: Env) -> None:
    device = definition["interface"]
    addresses = [(host, a) for host, found in targets.items() for a in found]
    # OpenConnect's parent returns before its child creates the device and runs
    # the script, which brings the link up and routes these addresses. Wait for
    # that, bounded; only then add a missing route by hand or give up.
    deadline = time.monotonic() + paths.wait_limit(10, env)
    while True:
        missing = [
            (host, address, current)
            for host, address in addresses
            if (current := _route(address, env)) != device
        ]
        remaining = deadline - time.monotonic()
        if not missing or remaining <= 0:
            break
        time.sleep(min(0.1, remaining))
    other_interfaces = _other_interfaces(definition["name"], env)
    for host, address, current in missing:
        cannot = f"Cannot install route for {host} ({address}) via {device!r}."
        if _protected(current, other_interfaces):
            raise _failure(
                "route-conflict", f"{cannot} It already routes through {current!r}."
            )
        try:
            action = "add" if definition.get("kind") == "openvpn" else "replace"
            _sudo(env, "-n", "ip", "route", action, f"{address}/32", "dev", device)
        except ActionFailed as error:
            raise _failure("route-failed", f"{cannot} {_said(error)}") from error
        if (current := _route(address, env)) != device:
            now = f"It still routes through {current!r}." if current else "No route."
            raise _failure("route-failed", f"{cannot} {now}")
    if device in _default_devices(env):
        raise _failure(
            "default-route", f"The default route uses tunnel interface {device!r}."
        )


def _probe(
    host: str,
    port: int,
    env: Env,
    verified: dict[str, tuple[str, ...]] | None = None,
    resolved: dict[str, tuple[str, ...]] | None = None,
) -> tcp.Result:
    addresses = (
        resolved[host]
        if resolved is not None and host in resolved
        else _addresses(host, env)
    )
    if not addresses or (
        verified is not None and set(addresses) != set(verified.get(host, ()))
    ):
        return "no response"
    deadline = time.monotonic() + 10
    for address in addresses:
        if paths.test_enabled(env) and not address.startswith("127."):
            return "no response"
        try:
            with socket.create_connection(
                (address, port), timeout=max(0, deadline - time.monotonic())
            ):
                pass
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "no response"
    return "ok"


def _probes(
    probes: Sequence[Sequence],
    env: Env,
    *,
    verified: dict[str, tuple[str, ...]] | None = None,
    resolved: dict[str, tuple[str, ...]] | None = None,
) -> list[tcp.Result]:
    """Probe concurrently, so that the slowest probe bounds the total."""
    if not probes:
        return []
    with ThreadPoolExecutor(max_workers=min(len(probes), 32)) as pool:
        return list(
            pool.map(lambda probe: _probe(*probe, env, verified, resolved), probes)
        )


def _legacy_prefix(
    definition: dict, executable: Path, env: Env, resources: ExitStack
) -> list[str]:
    if not definition["legacy_tls"]:
        return []
    version = run.run([executable, "--version"], timeout=10, env=env)
    return login.openssl_prefix(
        definition, version.stdout + "\n" + version.stderr, resources=resources
    )


def _ignore_term(*_):
    pass


def _run_openconnect(argv, **options):
    # Exec resets this handler so SIGTERM can still stop the isolated daemon.
    with _signals(_ignore_term, _TERM):
        return subprocess.run(argv, **options)


def _dns_metadata(hook: vpn_hook._Hook) -> tuple[str, tuple[str, ...]] | None:
    try:
        return hook.read()
    except ActionFailed as error:
        problem = error.problems[0]
        if problem.code != "host-unresolved":
            raise
        raise ActionFailed(
            Problem(
                problem.code,
                problem.message,
                "Check the IPv4 DNS servers advertised by this VPN.",
            )
        ) from error


def _wait_for_dns(
    hook: vpn_hook._Hook, record: records.TunnelRecord, env: Env
) -> tuple[str, tuple[str, ...]]:
    name, device, log = record["name"], record["interface"], record["log"]
    deadline = time.monotonic() + paths.wait_limit(10, env)
    while (remaining := deadline - time.monotonic()) > 0:
        metadata = _dns_metadata(hook)
        try:
            present = _link(device, env, timeout=remaining)
        except ActionFailed as error:
            _dns_metadata(hook)
            if error.problems[0].code == "timeout":
                break
            raise
        if metadata is None:
            metadata = _dns_metadata(hook)
        if _live_record(record, env) is None:
            raise _failure(
                "start-failed", f"OpenConnect for {name!r} exited. See {log}."
            )
        if metadata is not None and present:
            return metadata
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    _dns_metadata(hook)
    raise _failure(
        "start-failed",
        f"The VPN interface and DNS setup did not become ready. See {log}.",
    )


def _strict_rp_filter(device: str, env: Env) -> bool:
    # Linux uses the larger of the global and incoming interface settings.
    conf = paths.proc_root(env) / "sys/net/ipv4/conf"
    try:
        values = [
            (conf / name / "rp_filter").read_bytes().strip() for name in ("all", device)
        ]
    except OSError:
        return False
    return set(values) <= {b"0", b"1"} and b"1" in values


@contextmanager
def _dns_route(
    device: str, gateway: str, token: str, interfaces: set[str], env: Env, server: str
) -> Iterator[None]:
    def require_owner():
        # A later launch may have reused the device name and server address.
        marker = f"alias tunnelholder-{token}:{gateway}"
        link = _ip(env, "link", "show", "dev", device)
        if not any(line.strip() == marker for line in link.splitlines()):
            raise _failure(
                "route-failed", f"Cannot verify VPN interface ownership for {device!r}."
            )

    # Binding controls egress, but strict reverse-path filtering also checks the reply.
    try:
        needed = _check_fallback_routes(
            {"VPN DNS server": (server,)},
            interfaces,
            env,
            gateway=gateway,
            skip_via=device,
        )
    except ActionFailed as error:
        if error.problems[0].code in ("route-conflict", "route-loop"):
            require_owner()
            raise vpn_dns.RouteConflict(error.problems) from error
        raise
    require_owner()
    if not needed:
        try:
            yield
        finally:
            require_owner()
        return
    route = (f"{server}/32", "dev", device)
    try:
        _sudo(env, "-n", "ip", "route", "add", *route, timeout=10)
    except ActionFailed as error:
        raise _failure(
            "route-failed",
            f"Cannot install temporary VPN DNS route via {device!r}. {_said(error)}",
        ) from error
    try:
        if _route(server, env) != device:
            raise _failure("route-failed", f"VPN DNS route does not use {device!r}.")
        require_owner()
        yield
    finally:
        try:
            require_owner()
            _sudo(env, "-n", "ip", "route", "del", *route, timeout=10)
            if device in _devices(_ip(env, "-4", "route", "show", route[0])):
                raise _failure("route-failed", "The temporary route is still present.")
        except ActionFailed as error:
            raise _failure(
                "route-failed",
                f"Cannot remove temporary VPN DNS route via {device!r}. {_said(error)}",
            ) from error


def _vpn_answers(
    hosts: Sequence[str],
    servers: Sequence[str],
    device: str,
    env: Env,
    route: vpn_dns.ServerRoute,
) -> dict[str, tuple[str, ...]]:
    if paths.test_enabled(env):
        raise _failure("host-unresolved", "VPN DNS is unavailable in test mode.")
    return vpn_dns.resolve(hosts, servers, device, route=route)


def _verify_fallback(
    record: records.TunnelRecord, targets: dict[str, str], default: str, env: Env
) -> None:
    name, device, log = record["name"], record["interface"], record["log"]
    for address, host in targets.items():
        exact = _ip(env, "-4", "route", "show", f"{address}/32")
        if set(_devices(exact)) != {device} or _route(address, env) != device:
            raise _failure(
                "route-failed",
                f"{host} ({address}) lacks a verified host route through {device!r}.",
            )
    current = _default_routes(env)
    if current != default or device in _devices(current):
        raise _failure(
            "default-route", f"The default route changed while starting {name!r}."
        )
    if not _link(device, env) or _live_record(record, env) is None:
        raise _failure(
            "start-failed",
            f"The OpenConnect process or interface for {name!r} is unavailable. "
            f"See {log}.",
        )


def _finish_dns_start(
    hook: vpn_hook._Hook,
    record: records.TunnelRecord,
    targets: dict[str, tuple[str, ...]],
    default: str,
    env: Env,
) -> dict[str, tuple[str, ...]]:
    device = record["interface"]
    gateway, servers = _wait_for_dns(hook, record, env)
    deferred = {}
    spellings = {}
    for host, addresses in targets.items():
        if not addresses:
            # DNS ignores a final dot, but Linux hosts lookups distinguish it.
            deferred.setdefault(_host_key(host), host)
            spellings.setdefault(host.lower(), host)
    route: vpn_dns.ServerRoute = nullcontext
    if _strict_rp_filter(device, env):
        route = partial(
            _dns_route,
            device,
            gateway,
            hook.token,
            _other_interfaces(record["name"], env),
            env,
        )
    answers = _vpn_answers(tuple(deferred.values()), servers, device, env, route)
    verified = {
        host: addresses or answers[deferred[_host_key(host)]]
        for host, addresses in targets.items()
    }
    interfaces = _other_interfaces(record["name"], env)
    unique = _check_fallback_routes(verified, interfaces, env, gateway=gateway)
    for address, host in unique.items():
        try:
            _sudo(
                env,
                "-n",
                "ip",
                "route",
                "add",
                f"{address}/32",
                "dev",
                device,
                timeout=10,
            )
        except ActionFailed as error:
            raise _failure(
                "route-failed",
                f"Cannot install route for {host} ({address}) via {device!r}. "
                f"{_said(error)}",
            ) from error
    _verify_fallback(record, unique, default, env)
    owner = _mapping_owner(record)
    mappings = {host: verified[host] for host in spellings.values()}
    _hosts_change(env, "publish", hook.token, owner, mappings=mappings)
    observed = _resolve_addresses(verified, env)
    managed, _ = _hosts_read(vpn_hosts.snapshot, env) or ({}, None)
    for host, addresses in verified.items():
        key = _host_key(host)
        claim = managed.get(key)
        if key in deferred:
            valid = claim and claim.identity == (hook.token, owner)
        else:
            valid = not claim or not claim.covers(host, addresses)
        if not valid or set(observed[host]) != set(addresses):
            raise ActionFailed(
                Problem(
                    "host-unresolved",
                    f"The system resolver does not see the verified IPv4 "
                    f"addresses for {host!r}.",
                    "Check the hosts file and the holder's system resolver settings.",
                )
            )
    _verify_fallback(record, unique, default, env)
    return verified


def _rollback_system(record: records.TunnelRecord, env: Env) -> None:
    try:
        _signal_stop(record, env)
    finally:
        _remove_mappings(record, env)
    _require_no_link(record["interface"], env)
    records.remove(record["name"], env)


def _launch(
    body: dict,
    result: login.LoginResult,
    directory: Path,
    old: records.TunnelRecord | None,
    targets: dict[str, tuple[str, ...]],
    env: Env,
) -> dict[str, tuple[str, ...]] | None:
    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    executable, slicer = _programs(env)
    pid_file = directory / f"{name}.pid"
    log = directory / f"{name}.log"
    args, host, cookie = login.openconnect_args(result, definition)
    stopped = False
    record = None
    protection = ExitStack()
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            _check_pid_file(pid_file)
            prefix = _legacy_prefix(definition, executable, env, resources)
            protection.enter_context(_signals(signal.SIG_IGN, _TERM))
            if old:
                _signal_stop(old, env)
                stopped = True
                _remove_mappings(old, env)
                _require_no_link(old["interface"], env)
                records.remove(name, env)
                # The old tunnel's routes and entries can mask conflicts.
                _, targets = _check_start(body, env)
            else:
                saved = records.read(name, env)
                if saved and saved["mode"] == "system" and _remove_mappings(saved, env):
                    _require_no_link(saved["interface"], env)
                    _, targets = _check_start(body, env)
            hook = None
            if not all(targets.values()):
                default = _default_routes(env)
                hook = resources.enter_context(
                    vpn_hook.setup(
                        device,
                        slicer,
                        log,
                        directory,
                        env,
                        other_interfaces=_other_interfaces(name, env),
                    )
                )
                script = hook.script
            else:
                routed = dict.fromkeys(a for found in targets.values() for a in found)
                command = shlex.join([str(slicer), "-v", *routed])
                script = f"{command} >>{shlex.quote(str(log))} 2>&1"
            _create_pid_file(pid_file)
            launch_error = None
            try:
                _run_openconnect(
                    [
                        _program("sudo", env),
                        "-n",
                        *prefix,
                        str(executable),
                        *args,
                        "--interface",
                        device,
                        "--script",
                        script,
                        "--background",
                        "--pid-file",
                        str(pid_file),
                        "--syslog",
                        "--disable-ipv6",
                        host,
                    ],
                    input=f"{cookie}\n".encode(),
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    env=env,
                    timeout=120,
                    check=True,
                    # Outside the terminal's foreground group, the session's end
                    # and Ctrl-C do not reach it; the sudo ticket is per session.
                    process_group=0,
                )
            except (ActionFailed, OSError, subprocess.SubprocessError) as error:
                launch_error = _failure(
                    "start-failed", f"OpenConnect failed to start {name!r}. See {log}."
                )
                if not pid_file.exists() or not pid_file.stat().st_size:
                    if hook is not None:
                        _dns_metadata(hook)
                    raise launch_error from error
            _check_pid_file(pid_file)
            try:
                verified_record = records.make_record(
                    definition,
                    pid=records.pid_from_file(pid_file),
                    executable=executable,
                    interface=device,
                    pid_file=pid_file,
                    log=log,
                    user=pwd.getpwuid(os.getuid()).pw_name,
                    client=body["client"],
                    env=env,
                )
            except ActionFailed:
                if hook is not None:
                    _dns_metadata(hook)
                raise
            if _live_record(verified_record, env) is None:
                if hook is not None:
                    _dns_metadata(hook)
                raise _failure(
                    "start-failed", f"OpenConnect for {name!r} exited. See {log}."
                )
            record = verified_record
            records.write(record, env)
            if launch_error:
                if hook is not None:
                    _dns_metadata(hook)
                raise launch_error
            if hook is not None:
                return _finish_dns_start(hook, record, targets, default, env)
            _verify(definition, targets, env)
    except BaseException as error:
        failure = (
            _failure("start-failed", f"Cannot start {name!r}. See {log}.")
            if isinstance(error, OSError)
            else error
        )
        try:
            if record is not None:
                _rollback_system(record, env)
        except (ActionFailed, OSError) as cleanup:
            if not isinstance(failure, ActionFailed):
                raise failure from cleanup
            problems = (
                cleanup.problems
                if isinstance(cleanup, ActionFailed)
                else [Problem("stop-failed", f"Cannot clean up {name!r}. See {log}.")]
            )
            raise ActionFailed((*failure.problems, *problems)) from cleanup
        finally:
            if stopped:
                output.note(f"The previous tunnel {name!r} was already stopped.")
        if failure is error:
            raise
        raise failure from error
    finally:
        protection.close()
    return None


def _inspect_namespace(
    record: records.TunnelRecord,
    addresses: list[str],
    probes: list[list],
    env: Env,
    *,
    ask_dns: bool = False,
    starting: bool = False,
) -> dict | None:
    helper, definition = record["helper"], record["definition"]
    options = {}
    # OpenVPN's helper adds no DNS routes, and older records name no server.
    if ask_dns and definition.get("kind") in OPENCONNECT_KINDS:
        server = definition.get("server") or ""
        host = urlsplit(server if "//" in server else f"//{server}").hostname
        options = {"dns_name": host or "", "starting": starting}
    return netns.inspect(
        helper["pid"],
        helper["pid_start"],
        record["interface"],
        addresses,
        probes,
        env,
        **options,
    )


def _wait_for_helper(
    name: str, ready: Path, log: Path, env: Env
) -> records.HelperIdentity:
    deadline = time.monotonic() + paths.wait_limit(10, env)
    while True:
        helper = netns.read_ready(ready, env)
        if helper and netns.process_start(helper["pid"], env) == helper["pid_start"]:
            return helper
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _failure(
                "helper-timeout",
                f"The namespace helper for {name!r} did not start. See {log}.",
            )
        time.sleep(min(0.1, remaining))


def _verify_namespace(
    record: records.TunnelRecord, routed: list[str], env: Env
) -> None:
    device = record["interface"]
    observed = _inspect_namespace(record, routed, [], env)
    for host, addresses in record["addresses"].items():
        for address in addresses:
            if (
                not observed
                or not observed["device"]
                or observed["routes"].get(address) != {"dev": device, "host": True}
            ):
                raise _failure(
                    "route-failed",
                    f"Cannot find route for {host} ({address}) via {device} "
                    "inside the tunnel's namespace.",
                )
    if observed and observed["default"]:
        raise _failure(
            "default-route",
            "The default route in the tunnel's namespace uses "
            f"{observed['default'][0]}.",
        )


def _probe_targets(
    addresses: dict[str, list[str]], probes: Sequence[Sequence]
) -> list[list]:
    unique = dict.fromkeys(
        (address, port) for host, port in probes for address in addresses.get(host, [])
    )
    return [[address, port] for address, port in unique]


def _probe_results(
    addresses: dict[str, list[str]], probes: Sequence[Sequence], observed: dict | None
) -> list[tcp.Result]:
    answers = {
        (probe["address"], probe["port"]): tcp.result_of(probe)
        for probe in (observed["probes"] if observed else [])
    }

    def combine(host, port):
        """Accept a host when all its addresses do. Any refusal is still an answer."""
        results = {
            answers.get((address, port), "no response")
            for address in addresses.get(host, ())
        }
        if results == {"ok"}:
            return "ok"
        return "refused" if "refused" in results else "no response"

    return [combine(host, port) for host, port in probes]


def _probe_rows(
    probes: Sequence[Sequence], results: Sequence[tcp.Result]
) -> list[dict]:
    return [
        tcp.row(host, port, result)
        for (host, port), result in zip(probes, results, strict=True)
    ]


def _rollback_namespace(
    name: str, record: records.TunnelRecord | None, ready: Path, env: Env
) -> None:
    if record:
        if record["helper"] is None:
            # A helper can become ready while a failed launch is unwinding.
            try:
                record["helper"] = netns.read_ready(ready, env)
            except ActionFailed:
                pass
        _signal_stop(record, env)
    ready.unlink(missing_ok=True)
    records.remove(name, env)


def _launch_namespace(
    body: dict,
    result: login.LoginResult,
    directory: Path,
    old: records.TunnelRecord | None,
    targets: dict[str, tuple[str, ...]],
    env: Env,
) -> tuple[list[tcp.Result], dict | None]:
    from ..holder.interface import _local_command

    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    executable = _program("openconnect", env, *_namespace_dirs(env))
    pid_file = directory / f"{name}.pid"
    log = directory / f"{name}.log"
    ready = netns.ready_path(name, env)
    args, host, cookie = login.openconnect_args(result, definition)
    stopped = launched = False
    record = None
    protection = ExitStack()
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            _check_pid_file(pid_file)
            prefix = _legacy_prefix(definition, executable, env, resources)
            protection.enter_context(_signals(signal.SIG_IGN, _TERM))
            if old:
                _signal_stop(old, env)
                stopped = True
                ready.unlink(missing_ok=True)
                records.remove(name, env)
                _, targets = _check_start(body, env)
            ready.unlink(missing_ok=True)
            addresses = {target: list(found) for target, found in targets.items()}
            routed = list(
                dict.fromkeys(a for found in addresses.values() for a in found)
            )
            command = shlex.join(
                [
                    "exec",
                    *_local_command(),
                    "agent",
                    "namespace",
                    name,
                    *routed,
                    "--device",
                    device,
                    "--ready",
                    str(ready),
                ]
            )
            script = f"{command} >>{shlex.quote(str(log))} 2>&1"
            argv = [
                str(executable),
                *args,
                "--script-tun",
                "--script",
                script,
                "--background",
                "--pid-file",
                str(pid_file),
                "--syslog",
                "--disable-ipv6",
                host,
            ]
            _create_pid_file(pid_file)
            launched = True
            launch_error = None
            try:
                _run_openconnect(
                    argv,
                    input=f"{cookie}\n".encode(),
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    env={**env, **dict(item.split("=", 1) for item in prefix)},
                    timeout=120,
                    check=True,
                    start_new_session=True,
                )
            except (OSError, subprocess.SubprocessError) as error:
                launch_error = _failure(
                    "start-failed",
                    f"OpenConnect failed to start {name!r}. See {log}.",
                )
                if not pid_file.exists() or not pid_file.stat().st_size:
                    raise launch_error from error
            _check_pid_file(pid_file)
            record = records.make_record(
                definition,
                pid=records.pid_from_file(pid_file),
                executable=executable,
                interface=device,
                pid_file=pid_file,
                log=log,
                user=pwd.getpwuid(os.getuid()).pw_name,
                client=body["client"],
                mode="namespace",
                addresses=addresses,
                env=env,
            )
            if _live_record(record, env) is None:
                raise _failure(
                    "start-failed", f"OpenConnect for {name!r} exited. See {log}."
                )
            if launch_error:
                raise launch_error
            record["helper"] = _wait_for_helper(name, ready, log, env)
            records.write(record, env)
            _verify_namespace(record, routed, env)
            probes = definition["probes"]
            observed = _inspect_namespace(
                record,
                routed,
                _probe_targets(addresses, probes),
                env,
                ask_dns=True,
                starting=True,
            )
            return _probe_results(addresses, probes, observed), observed
    except BaseException as error:
        failure = (
            _failure("start-failed", f"Cannot start {name!r}. See {log}.")
            if isinstance(error, OSError)
            else error
        )
        try:
            if launched:
                _rollback_namespace(name, record, ready, env)
        except (ActionFailed, OSError) as cleanup:
            if not isinstance(failure, ActionFailed):
                raise failure from cleanup
            problems = (
                cleanup.problems
                if isinstance(cleanup, ActionFailed)
                else [Problem("stop-failed", f"Cannot clean up {name!r}. See {log}.")]
            )
            raise ActionFailed((*failure.problems, *problems)) from cleanup
        finally:
            if stopped:
                output.note(f"The previous tunnel {name!r} was already stopped.")
        if failure is error:
            raise
        raise failure from error
    finally:
        protection.close()


def start(body: dict, result: login.LoginResult, env: Env) -> None:
    """Launch after login and roll back if readiness or route verification fails."""
    probes = body["tunnel"]["probes"]
    observed = None
    with _change(env) as directory:
        old, targets = _check_start(body, env)
        if old and not body["replace"]:
            raise _failure("tunnel-running", "The tunnel is already running.")
        if body["mode"] == "namespace":
            results, observed = _launch_namespace(
                body, result, directory, old, targets, env
            )
        else:
            verified = _launch(body, result, directory, old, targets, env)
    if body["mode"] == "system":
        resolved = None
        if verified is not None:
            folded = {
                _host_key(host): addresses for host, addresses in verified.items()
            }
            resolved = {
                host: verified.get(host, folded.get(_host_key(host), ()))
                for host, _ in probes
            }
        results = _probes(probes, env, resolved=resolved)
    tcp.show_start(
        body["tunnel"]["name"],
        _probe_rows(probes, results),
        dns=(observed or {}).get("dns"),
    )


def report_tunnels(tunnels: list[str] | None, env: Env) -> list[dict]:
    """Return record, process and interface observations."""
    selected = (
        records.list(env)
        if tunnels is None
        else (
            record
            for name in dict.fromkeys(tunnels)
            if (record := records.read(name, env))
        )
    )
    entries = []
    for record in selected:
        process = records.match(record, env).state
        helper = records.helper_state(record, env)
        if record["mode"] == "namespace":
            observed = (
                _inspect_namespace(record, [], [], env) if helper == "running" else None
            )
            present = observed is not None and observed["device"]
        else:
            present = _link(record["interface"], env)
        entries.append(
            {
                "name": record["name"],
                "record": record,
                "process": process,
                "interface_present": present,
                "mode": record["mode"],
                "helper": helper,
            }
        )
    return entries


def report_namespace(env: Env) -> dict:
    from ..holder.interface import program_version

    capability = netns.capability(env)
    programs = []
    directories = _namespace_dirs(env)
    for name, before_path in (
        ("openconnect", directories),
        ("openvpn", directories),
        ("tailscale", ()),
    ):
        path = run.find_program(name, before_path=before_path, env=env)
        programs.append(
            {
                "name": name,
                "path": path,
                "version": program_version(name, path, env) if path else None,
            }
        )
    return {**capability, "programs": programs}


def report_context(
    context: str, sections: list[str], hosts: list[str], probes: list[list], env: Env
) -> dict:
    record = records.read(context, env)
    observed = None
    addresses = {}
    if (
        record
        and record["mode"] == "namespace"
        and records.match(record, env).state == "running"
        and records.helper_state(record, env) == "running"
    ):
        recorded = record["addresses"]
        routed = list(dict.fromkeys(a for found in recorded.values() for a in found))
        folded = {host.casefold(): found for host, found in recorded.items()}
        requested = [*hosts, *(host for host, _ in probes)]
        addresses = {
            host: recorded.get(host, folded.get(host.casefold(), []))
            for host in requested
        }
        targets = _probe_targets(addresses, probes) if "probes" in sections else []
        observed = _inspect_namespace(
            record, routed, targets, env, ask_dns="probes" in sections
        )
    available = observed is not None
    reply = {"context": {"tunnel": context, "available": available}}
    if "routes" in sections:
        routes = {}
        for host in dict.fromkeys(hosts):
            found = addresses.get(host, []) if available else []
            devices = {
                observed["routes"].get(address, {}).get("dev") for address in found
            }
            routes[host] = {
                "address": found[0] if found else None,
                "dev": devices.pop() if len(devices) == 1 else None,
            }
        reply["routes"] = {
            "hosts": routes,
            "default": observed["default"] if available else [],
        }
    if "probes" in sections:
        reply["probes"] = _probe_rows(
            probes, _probe_results(addresses, probes, observed)
        )
        if observed and "dns" in observed:
            # Clients refuse an unknown field beside the requested sections.
            reply["context"]["dns"] = observed["dns"]
    return reply


def report_routes(hosts: list[str], env: Env) -> dict:
    """Read each host's route, common to all its addresses, and the default routes."""
    return report_network(hosts, None, env)["routes"]


def _resolve_addresses(hosts: Iterable[str], env: Env) -> dict[str, tuple[str, ...]]:
    unique = dict.fromkeys(hosts)
    if len(unique) < 2:
        return {host: _addresses(host, env) for host in unique}
    with ThreadPoolExecutor(max_workers=min(len(unique), 8)) as pool:
        answers = pool.map(lambda host: _addresses(host, env), unique)
        return dict(zip(unique, answers, strict=True))


def report_network(hosts: list[str], probes: list[list] | None, env: Env) -> dict:
    """Check routes and probe the same IPv4 addresses, including empty answers."""
    resolved = _resolve_addresses(hosts, env)
    routes = {}
    for host, addresses in resolved.items():
        devices = {_route(address, env) for address in addresses}
        routes[host] = {
            "address": addresses[0] if addresses else None,
            "dev": devices.pop() if len(devices) == 1 else None,
        }
    report = {"routes": {"hosts": routes, "default": _default_devices(env)}}
    if probes is not None:
        report["probes"] = report_probes(probes, env, resolved=resolved)
    return report


def report_probes(
    probes: list[list], env: Env, *, resolved: dict[str, tuple[str, ...]] | None = None
) -> list[dict]:
    """Observe TCP connectivity to the requested destinations."""
    return _probe_rows(probes, _probes(probes, env, resolved=resolved))
