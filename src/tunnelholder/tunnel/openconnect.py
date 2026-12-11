"""Start, stop and observe OpenConnect tunnels on a holder."""

import os
import pwd
import shlex
import signal
import socket
import stat
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from fcntl import LOCK_EX, flock
from pathlib import Path
from typing import BinaryIO

from .. import names, output, paths, run
from ..config.schema import VPN_KINDS
from ..errors import ActionFailed, Problem
from ..holder import records
from . import login, netns

_TUNNEL_PREFIXES = ("tun", "vpn-", "tailscale", "th-")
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


def _ip(env: Env, *args: str, absent: tuple[bytes, ...] = ()) -> str:
    try:
        result = run.run(
            ["ip", *args],
            timeout=10,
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


def _route(address: str, env: Env) -> str | None:
    return next(
        _devices(
            _ip(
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
        ),
        None,
    )


def _default_devices(env: Env) -> list[str]:
    # BusyBox ignores "default" as a selector and lists every route.
    return list(_devices(_ip(env, "-4", "route", "show", "0.0.0.0/0")))


def _link(device: str, env: Env) -> bool:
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
    record = _live_record(record, env)
    if record and not body["replace"]:
        return record, {}
    if not namespace:
        interfaces = _other_interfaces(name, env)
        owns_device = record is not None and record["interface"] == device
        if device in interfaces or (not owns_device and _link(device, env)):
            raise _failure(
                "interface-in-use",
                f"Interface {device!r} already exists without a matching "
                f"record for {name!r}.",
            )
    targets = {}
    for host in definition["hosts"]:
        addresses = _addresses(host, env)
        if not addresses:
            raise _failure(
                "host-unresolved", f"Cannot resolve {host!r} to IPv4 on the holder."
            )
        targets[host] = addresses
        if namespace:
            continue
        for address in addresses:
            current = _route(address, env)
            if _protected(current, interfaces) and (
                record is None
                or current != record["interface"]
                or current in interfaces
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
            flock(lock, LOCK_EX)
        except OSError as error:
            raise _failure("tunnel-lock", f"Cannot lock {directory}.") from error
        yield directory


def _sudo(env: Env, *args: str) -> None:
    try:
        run.run(
            ["sudo", *args],
            timeout=120,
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
        record = records.read(name, env)
        running = _live_record(record, env)
        if record and record["mode"] == "namespace":
            _signal_stop(record, env)
            netns.ready_path(name, env).unlink(missing_ok=True)
        elif record or run.find_program("ip", env=env):
            if running:
                _sudo(env, "-v")
                _signal_stop(running, env)
            device = record["interface"] if record else names.interface_name(name)
            _require_no_link(device, env)
        if record:
            records.remove(name, env)
    output.note(f"Stopped {name!r}." if running else f"Tunnel {name!r} is not running.")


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
            _sudo(env, "-n", "ip", "route", "replace", f"{address}/32", "dev", device)
        except ActionFailed as error:
            raise _failure("route-failed", f"{cannot} {_said(error)}") from error
        if (current := _route(address, env)) != device:
            now = f"It still routes through {current!r}." if current else "No route."
            raise _failure("route-failed", f"{cannot} {now}")
    if device in _default_devices(env):
        raise _failure(
            "default-route", f"The default route uses tunnel interface {device!r}."
        )


def _probe(host: str, port: int, env: Env) -> bool:
    addresses = _addresses(host, env)
    if not addresses:
        return False
    deadline = time.monotonic() + 10
    for address in addresses:
        if paths.test_enabled(env) and not address.startswith("127."):
            return False
        try:
            with socket.create_connection(
                (address, port), timeout=max(0, deadline - time.monotonic())
            ):
                pass
        except OSError:
            return False
    return True


def _probes(probes: Sequence[Sequence], env: Env) -> list[bool]:
    """Probe concurrently, so that the slowest probe bounds the total."""
    if not probes:
        return []
    with ThreadPoolExecutor(max_workers=min(len(probes), 32)) as pool:
        return list(pool.map(lambda probe: _probe(*probe, env), probes))


def _legacy_prefix(
    definition: dict, executable: Path, env: Env, resources: ExitStack
) -> list[str]:
    if not definition["legacy_tls"]:
        return []
    version = run.run([executable, "--version"], timeout=10, env=env)
    return login.openssl_prefix(
        definition, version.stdout + "\n" + version.stderr, resources=resources
    )


def _launch(
    body: dict,
    result: login.LoginResult,
    directory: Path,
    old: records.TunnelRecord | None,
    targets: dict[str, tuple[str, ...]],
    env: Env,
) -> None:
    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    executable, slicer = _programs(env)
    pid_file = directory / f"{name}.pid"
    log = directory / f"{name}.log"
    args, host, cookie = login.openconnect_args(result, definition)
    stopped = False
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            _check_pid_file(pid_file)
            prefix = _legacy_prefix(definition, executable, env, resources)
            if old:
                _signal_stop(old, env)
                stopped = True
                _require_no_link(old["interface"], env)
                records.remove(name, env)
                # Routes through the old interface can have masked conflicts.
                _, targets = _check_start(body, env)
            # vpn-slice gets the addresses _verify checks: it routes addresses
            # before it returns, but looks names up over the VPN in a child
            # that routes them later, if the VPN's DNS knows them.
            routed = dict.fromkeys(a for found in targets.values() for a in found)
            command = shlex.join([str(slicer), "-v", *routed])
            script = f"{command} >>{shlex.quote(str(log))} 2>&1"
            _create_pid_file(pid_file)
            launch_error = None
            try:
                subprocess.run(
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
                env=env,
            )
            if _live_record(record, env) is None:
                raise _failure(
                    "start-failed", f"OpenConnect for {name!r} exited. See {log}."
                )
            try:
                records.write(record, env)
                if launch_error:
                    raise launch_error
                _verify(definition, targets, env)
            except ActionFailed as error:
                try:
                    _signal_stop(record, env)
                    _require_no_link(device, env)
                    records.remove(name, env)
                except ActionFailed as cleanup:
                    raise ActionFailed(
                        (*error.problems, *cleanup.problems)
                    ) from cleanup
                raise
    except (ActionFailed, OSError) as error:
        if stopped:
            output.note(f"The previous tunnel {name!r} was already stopped.")
        if isinstance(error, OSError):
            raise _failure(
                "start-failed", f"Cannot start {name!r}. See {log}."
            ) from error
        raise


def _inspect_namespace(
    record: records.TunnelRecord,
    addresses: list[str],
    probes: list[list],
    env: Env,
) -> dict | None:
    helper = record["helper"]
    return netns.inspect(
        helper["pid"], helper["pid_start"], record["interface"], addresses, probes, env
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
) -> list[bool]:
    answered = {
        (probe["address"], probe["port"])
        for probe in (observed["probes"] if observed else [])
        if probe["ok"]
    }
    return [
        bool(found := addresses.get(host))
        and all((address, port) in answered for address in found)
        for host, port in probes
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
) -> list[bool]:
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
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            _check_pid_file(pid_file)
            prefix = _legacy_prefix(definition, executable, env, resources)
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
                subprocess.run(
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
            if not probes:
                return []
            observed = _inspect_namespace(
                record, [], _probe_targets(addresses, probes), env
            )
            return _probe_results(addresses, probes, observed)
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


def start(body: dict, result: login.LoginResult, env: Env) -> None:
    """Launch after login and roll back if readiness or route verification fails."""
    probes = body["tunnel"]["probes"]
    with _change(env) as directory:
        old, targets = _check_start(body, env)
        if old and not body["replace"]:
            raise _failure("tunnel-running", "The tunnel is already running.")
        if body["mode"] == "namespace":
            results = _launch_namespace(body, result, directory, old, targets, env)
        else:
            _launch(body, result, directory, old, targets, env)
    if body["mode"] == "system":
        results = _probes(probes, env)
    name = body["tunnel"]["name"]
    failed = [
        f"{host}:{port}"
        for (host, port), ok in zip(probes, results, strict=True)
        if not ok
    ]
    if failed:
        output.warn(
            f"Tunnel {name!r} is degraded. No TCP response from {', '.join(failed)}."
        )
    else:
        output.note(f"Tunnel {name!r} is up.")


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
    for name, directories in (("openconnect", _namespace_dirs(env)), ("tailscale", ())):
        path = run.find_program(name, before_path=directories, env=env)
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
        observed = _inspect_namespace(record, routed, targets, env)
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
        reply["probes"] = [
            {"host": host, "port": port, "ok": ok}
            for (host, port), ok in zip(
                probes, _probe_results(addresses, probes, observed), strict=True
            )
        ]
    return reply


def report_routes(hosts: list[str], env: Env) -> dict:
    """Read each host's route, common to all its addresses, and the default routes."""
    routes = {}
    for host in dict.fromkeys(hosts):
        addresses = _addresses(host, env)
        devices = {_route(address, env) for address in addresses}
        routes[host] = {
            "address": addresses[0] if addresses else None,
            "dev": devices.pop() if len(devices) == 1 else None,
        }
    return {"hosts": routes, "default": _default_devices(env)}


def report_probes(probes: list[list], env: Env) -> list[dict]:
    """Observe TCP connectivity to the requested destinations."""
    return [
        {"host": host, "port": port, "ok": ok}
        for (host, port), ok in zip(probes, _probes(probes, env), strict=True)
    ]
