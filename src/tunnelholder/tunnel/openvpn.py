"""Start and stop OpenVPN tunnels on a holder."""

import json
import os
import pwd
import shlex
import signal
import subprocess
import time
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

from .. import output, paths, run
from ..errors import ActionFailed, Problem
from ..holder import records
from ..holder.interface import program_version
from . import handoff, login, netns, ovpn, ovpn_mgmt
from .openconnect import (
    _NAMESPACE_FIXES,
    Env,
    _addresses,
    _change,
    _check_pid_file,
    _check_stale_mappings,
    _create_pid_file,
    _failure,
    _inspect_namespace,
    _ip,
    _link,
    _live_record,
    _namespace_dirs,
    _other_interfaces,
    _prepare_log,
    _probe_results,
    _probe_targets,
    _probes,
    _program,
    _protected,
    _require_no_link,
    _require_visible_proc,
    _rollback_namespace,
    _route,
    _signal_stop,
    _sudo,
    _verify,
    _verify_namespace,
    _wait_for_helper,
)

_SYSTEM_DIRS = ("/usr/sbin", "/usr/local/sbin", "/usr/bin")
_IP_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
_FILTERS = ("ifconfig-ipv6", "route-ipv6", "redirect-gateway", "dhcp-option", "dns")
_PATH_FIX = (
    "Set XDG_STATE_HOME on the holder to a shorter path without quotes or backslashes."
)


@dataclass(frozen=True)
class _Start:
    program: Path
    version: tuple[int, ...]
    targets: dict[str, tuple[str, ...]]
    remotes: tuple[tuple[str, int, str], ...]


@dataclass(frozen=True)
class _SystemStart(_Start):
    sudo: Path
    ip: Path


def arguments(
    mode, *, program, device, pid_file, log, hook, addresses, version, management=None
) -> list[str]:
    """Build the OpenVPN command used by the holder or the namespace helper."""
    if mode not in ("system", "namespace"):
        raise ValueError("unknown OpenVPN mode")
    command = [
        str(program),
        "--config",
        "stdin",
        "--script-security",
        "2" if mode == "system" else "1",
        "--dev",
        device,
        "--dev-type",
        "tun",
        "--disable-dco",
        "--route-nopull",
    ]
    if mode == "system":
        command.extend(["--ifconfig-noexec", "--route-noexec", "--up", _up(hook)])
    else:
        for address in addresses:
            command.extend(["--route", address, "255.255.255.255"])
    command.extend(
        ["--server-poll-timeout", "10", "--connect-retry", "1", "--persist-tun"]
    )
    for option in _FILTERS:
        command.extend(["--pull-filter", "ignore", option])
    command.extend(["--auth-retry", "none"])
    if management is not None:
        sock, user = management
        command.extend(
            [
                "--auth-user-pass",
                "--auth-nocache",
                "--management",
                str(sock),
                "unix",
                "--management-query-passwords",
                "--management-client-user",
                user,
            ]
        )
    if mode == "system":
        command.extend(["--daemon", device])
    if version >= (2, 7):
        command.extend(["--dns-updown", "disable"])
    command.extend(["--writepid", str(pid_file), "--log-append", str(log)])
    return command


def _up(hook: Path) -> str:
    return f'/bin/sh "{hook}"'


def hook_text(ip, device, addresses) -> str:
    """Build the up hook from the checked device and routed addresses."""
    ip = shlex.quote(str(ip))
    lines = [
        "set -eu",
        f'[ "$dev" = {shlex.quote(device)} ] || exit 1',
        """case "$ifconfig_local" in ''|*[!0-9.]*) exit 1 ;; esac""",
        """case "$tun_mtu" in ''|*[!0-9]*) exit 1 ;; esac""",
        f'{ip} addr replace "$ifconfig_local/32" dev "$dev"',
        f'{ip} link set dev "$dev" mtu "$tun_mtu" up',
    ]
    lines.extend(f'{ip} route add {address}/32 dev "$dev"' for address in addresses)
    return "\n".join(lines) + "\n"


def budget(count: int) -> int:
    return 11 * max(count, 1) + 60


def _version(program: Path, env: Env) -> tuple[int, ...]:
    found = program_version("openvpn", str(program), env)
    version = tuple(map(int, found.split("."))) if found else ()
    if version < (2, 6):
        raise ActionFailed(
            Problem(
                "openvpn-version",
                f"OpenVPN 2.6 or newer is needed "
                f"(found {found or 'unknown'} at {program}).",
                "Install OpenVPN 2.6 or newer, using backports if needed. "
                "In namespace mode you can also put a copy in ~/.local/bin.",
            )
        )
    return version


def _remotes(definition: dict, env: Env) -> tuple[tuple[str, int, str], ...]:
    resolved = tuple(
        dict.fromkeys(
            (address, port, protocol)
            for host, port, protocol in definition["remotes"]
            for address in _addresses(host, env)
            if address != "0.0.0.0"
        )
    )
    if not resolved:
        raise _failure(
            "host-unresolved", "No server in the OpenVPN file resolves on this holder."
        )
    return resolved


def _ip_program(env: Env) -> Path:
    resolved = _program("ip", env, *_IP_DIRS)
    # Keep the applet's name when ip is a symlink to BusyBox.
    found = run.find_program("ip", before_path=_IP_DIRS, env=env)
    return Path(found).absolute() if found else resolved


def _with_ip(program: Path, env: Env) -> Env:
    return {
        **env,
        "PATH": str(program.parent) + os.pathsep + env.get("PATH", os.defpath),
    }


def _check_start(body: dict, env: Env) -> _Start | None:
    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    saved = record = records.read(name, env)
    if record and record["mode"] != body["mode"]:
        if _live_record(record, env):
            raise ActionFailed(
                Problem(
                    "tunnel-other-mode",
                    f"Tunnel {name!r} is running in {record['mode']} mode on "
                    "this holder.",
                    f"Run th tunnel down {name} first, with --on and this "
                    "holder's name.",
                )
            )
        record = None
    if body["replace"] and _live_record(record, env):
        raise ActionFailed(
            Problem(
                "openvpn-replace",
                f"Tunnel {name!r} is running. OpenVPN checks the password only after "
                "it starts, so a running tunnel is not replaced.",
                f"Run th tunnel down {name}, then th tunnel up {name}, "
                "with --on and this holder's name.",
            )
        )
    namespace = body["mode"] == "namespace"
    directories = _namespace_dirs(env) if namespace else _SYSTEM_DIRS
    program = _program("openvpn", env, *directories)
    version = _version(program, env)
    if namespace:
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
        sudo = _program("sudo", env)
        ip = _ip_program(env)
        env = _with_ip(ip, env)
        _require_visible_proc(env)
    if _live_record(record, env):
        return None
    if saved:
        _check_stale_mappings(saved, env)
    if not namespace:
        interfaces = _other_interfaces(name, env)
        if device in interfaces or _link(device, env):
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
    remotes = _remotes(definition, env)
    if namespace:
        if len(remotes) > 64:
            raise _failure(
                "start-failed", "The OpenVPN file names more than 64 server addresses."
            )
        _check_socket_path(definition, env)
        return _Start(program, version, targets, remotes)
    _check_system_routes(name, targets, remotes, interfaces, env)
    _check_hook_path(name, env)
    _check_socket_path(definition, env)
    return _SystemStart(program, version, targets, remotes, sudo, ip)


def _check_system_routes(name, targets, remotes, interfaces, env):
    servers = {address for address, _, _ in remotes}
    for host, addresses in targets.items():
        for address in addresses:
            if _ip(env, "-4", "route", "show", f"{address}/32").strip():
                raise _failure(
                    "route-conflict",
                    f"{host} ({address}) already has a host route.",
                )
            current = _route(address, env)
            if _protected(current, interfaces):
                raise _failure(
                    "route-conflict",
                    f"{host} ({address}) already routes through {current!r}.",
                )
    for host, addresses in targets.items():
        for address in addresses:
            if address in servers:
                raise ActionFailed(
                    Problem(
                        "route-loop",
                        f"Host {host!r} ({address}) is a server of tunnel {name!r}; "
                        "a route through the tunnel would cut its own connection.",
                        "Remove the host from what the tunnel routes, or use "
                        'vpn_mode = "namespace".',
                    )
                )


def _check_hook_path(name, env):
    state = paths.state_dir(env)
    hook = state / "tunnels" / f"{name}.up"
    if any(c in str(hook) for c in "\"'\\\r\n") or len(os.fsencode(_up(hook))) >= 256:
        raise ActionFailed(
            Problem(
                "start-failed",
                f"The state directory {state} cannot be passed to OpenVPN.",
                _PATH_FIX,
            )
        )


def _check_socket_path(definition, env):
    state = paths.state_dir(env)
    sock = state / "tunnels" / (definition["name"] + ".sock")
    if (
        definition["credentials"] == "client"
        and len(os.fsencode(sock)) > paths.SOCKET_PATH_MAX
    ):
        raise ActionFailed(
            Problem(
                "start-failed",
                f"The state directory {state} is too long for "
                "OpenVPN's management socket.",
                _PATH_FIX,
            )
        )


def preflight(body: dict, env: Env) -> tuple[bool, list[Problem]]:
    """Check the holder before the client collects credentials."""
    try:
        return _check_start(body, env) is None, []
    except ActionFailed as error:
        return False, list(error.problems)


def _write_hook(path: Path, text: str) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(
            dir=path.parent,
            prefix=".up-",
            mode="w",
            encoding="utf-8",
            errors="surrogateescape",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _auth_failed(name: str) -> ActionFailed:
    return ActionFailed(
        Problem(
            "vpn-auth-failed",
            f"The OpenVPN server refused the credentials for {name!r}.",
            "Check the username and password (a provider's service credentials, not "
            "the account password), then start the tunnel again.",
        )
    )


def _new_auth_failure(log: Path, offset: int) -> bool:
    try:
        with log.open("rb") as stream:
            stream.seek(offset)
            return any(b"AUTH_FAILED" in line for line in stream)
    except OSError:
        return False


def _startup_failure(name: str, log: Path, offset: int) -> ActionFailed:
    if _new_auth_failure(log, offset):
        return _auth_failed(name)
    return _failure("start-failed", f"OpenVPN did not start for {name!r}. See {log}.")


def _wait_for_pid(pid_file, log, offset, deadline):
    while True:
        _check_pid_file(pid_file)
        try:
            if pid_file.stat().st_size:
                return records.pid_from_file(pid_file)
        except FileNotFoundError:
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0 or _new_auth_failure(log, offset):
            return None
        time.sleep(min(0.05, remaining))


def _answer_initial(sock, result, record, env):
    deadline = time.monotonic() + paths.wait_limit(10, env)
    with ovpn_mgmt.connect(sock, deadline, lambda: _running(record, env)) as conn:
        for line in ovpn_mgmt.lines(conn, deadline=deadline):
            if ovpn_mgmt.refused(line):
                raise ovpn_mgmt.Rejected
            if ovpn_mgmt.question(line):
                ovpn_mgmt.answer(
                    conn,
                    result.values["username"],
                    result.values["password"],
                    time.monotonic() + paths.wait_limit(10, env),
                )
                return
    raise EOFError("OpenVPN did not ask for its credentials.")


def _wait_for_routes(record, addresses, seconds, log, offset, env):
    name, device = record["name"], record["interface"]
    deadline = time.monotonic() + paths.wait_limit(seconds, env)
    while True:
        if not _running(record, env):
            raise _startup_failure(name, log, offset)
        if record["mode"] == "namespace":
            observed = _inspect_namespace(record, list(addresses), [], env)
            if (
                observed
                and observed["device"]
                and all(
                    observed["routes"].get(address) == {"dev": device, "host": True}
                    for address in addresses
                )
            ):
                return
        elif all(_route(address, env) == device for address in addresses):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ActionFailed(
                Problem(
                    "connect-timeout",
                    f"OpenVPN did not connect {name!r} within {seconds} seconds. "
                    f"See {log}.",
                    "Check that this holder can reach the servers in the OpenVPN file, "
                    "then start the tunnel again.",
                )
            )
        time.sleep(min(0.2, remaining))


def _running(record, env):
    return bool(_live_record(record, env)) and (
        record["mode"] == "system" or records.helper_state(record, env) == "running"
    )


def _remove(name: str, directory: Path, env: Env) -> None:
    records.remove(name, env)
    for suffix in (".pid", ".up", ".sock"):
        (directory / (name + suffix)).unlink(missing_ok=True)


def _run_launcher(command, data, stream, env):
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=stream,
        stderr=subprocess.STDOUT,
        env=env,
        process_group=0,
    ) as launcher:
        try:
            launcher.communicate(data, timeout=120)
        except BaseException:
            launcher.kill()
            launcher.wait()
            raise
        return launcher.returncode == 0


def _input(result, remotes, credentials):
    profile = ovpn.rewrite_remotes(
        result.values["profile"], remotes, client_credentials=credentials == "client"
    )
    return ovpn.build_input(
        profile,
        result.values["username"] if credentials == "holder" else None,
        result.values["password"] if credentials == "holder" else None,
    )


def _initial_credentials(sock, result, record, log, offset, env):
    if record["definition"]["credentials"] == "client":
        try:
            _answer_initial(sock, result, record, env)
        except ovpn_mgmt.Rejected:
            raise _auth_failed(record["name"]) from None
        except (OSError, EOFError):
            raise _startup_failure(record["name"], log, offset) from None


def _waiting(name, seconds):
    output.note(f"Connecting {name} through OpenVPN; waiting up to {seconds} seconds.")


def _cleanup_failure(failure, cleanup, name, log):
    if not isinstance(failure, ActionFailed):
        raise failure from cleanup
    problems = (
        cleanup.problems
        if isinstance(cleanup, ActionFailed)
        else [Problem("stop-failed", f"Cannot clean up {name!r}. See {log}.")]
    )
    raise ActionFailed((*failure.problems, *problems)) from cleanup


def _launch(body, result, directory, checked, env):
    env = _with_ip(checked.ip, env)
    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    log = directory / f"{name}.log"
    pid_file = directory / f"{name}.pid"
    hook = directory / f"{name}.up"
    sock = directory / f"{name}.sock"
    user = pwd.getpwuid(os.getuid()).pw_name
    addresses = tuple(
        dict.fromkeys(
            address for found in checked.targets.values() for address in found
        )
    )
    credentials = definition["credentials"]
    management = (sock, user) if credentials == "client" else None
    data = _input(result, checked.remotes, credentials).encode("utf-8")
    command = arguments(
        "system",
        program=checked.program,
        device=device,
        pid_file=pid_file,
        log=log,
        hook=hook,
        addresses=addresses,
        version=checked.version,
        management=management,
    )
    seconds = budget(len(checked.remotes))
    record = None
    prepared = False
    launched = False
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            offset = os.fstat(stream.fileno()).st_size
            _check_pid_file(pid_file)
            prepared = True
            sock.unlink(missing_ok=True)
            _write_hook(hook, hook_text(checked.ip, device, addresses))
            _create_pid_file(pid_file)
            _waiting(name, seconds)
            # Defer the holder's cancellation without masking signals in the daemon.
            cancel = signal.getsignal(signal.SIGTERM)
            with (
                cancel.defer()
                if isinstance(cancel, handoff._Cancellation)
                else nullcontext()
            ):
                launched = True
                try:
                    launched_ok = _run_launcher(
                        [checked.sudo, "-n", *command], data, stream, env
                    )
                except (OSError, subprocess.SubprocessError):
                    launched_ok = False
                finally:
                    # A launcher can fail after its daemon starts.
                    pid_deadline = time.monotonic() + paths.wait_limit(10, env)
                    pid = _wait_for_pid(pid_file, log, offset, pid_deadline)
                    if pid is not None:
                        try:
                            record = records.make_record(
                                definition,
                                pid=pid,
                                executable=checked.program,
                                interface=device,
                                pid_file=pid_file,
                                log=log,
                                user=user,
                                client=body["client"],
                                mode="system",
                                request=body["request"],
                                env=env,
                            )
                        except ActionFailed:
                            pass
                if not launched_ok or _live_record(record, env) is None:
                    raise _startup_failure(name, log, offset)
            _initial_credentials(sock, result, record, log, offset, env)
            _wait_for_routes(record, addresses, seconds, log, offset, env)
            _verify(definition, checked.targets, env)
            if _live_record(record, env) is None:
                raise _startup_failure(name, log, offset)
            records.write(record, env)
            return record, offset
    except (ActionFailed, OSError, KeyboardInterrupt) as error:
        failure = error
        if isinstance(error, OSError):
            failure = (
                _startup_failure(name, log, offset)
                if launched
                else _failure(
                    "start-failed", f"Cannot prepare OpenVPN for {name!r}. See {log}."
                )
            )
        try:
            if launched:
                if record is not None:
                    _signal_stop(record, env)
                _require_no_link(device, env)
            if prepared:
                _remove(name, directory, env)
        except (ActionFailed, OSError) as cleanup:
            # Keep a live daemon reachable by down if sudo refused rollback.
            if record is not None and records.match(record, env).state == "running":
                records.write(record, env)
            _cleanup_failure(failure, cleanup, name, log)
        if failure is error:
            raise
        raise failure from None


def _handoff(outer, data):
    with outer.stdin as pipe:
        pending = memoryview(data)
        while pending:
            pending = pending[pipe.write(pending) :]


def _end_outer(outer, env):
    if outer.stdin is not None:
        outer.stdin.close()
    outer.terminate()
    try:
        outer.wait(timeout=paths.wait_limit(10, env))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(outer.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        outer.wait()


def _launch_namespace(body, result, directory, checked, env):
    from ..holder.interface import _local_command

    definition = body["tunnel"]
    name, device = definition["name"], definition["interface"]
    log = directory / f"{name}.log"
    pid_file = directory / f"{name}.pid"
    sock = directory / f"{name}.sock"
    ready = netns.ready_path(name, env)
    addresses = tuple(
        dict.fromkeys(
            address for found in checked.targets.values() for address in found
        )
    )
    endpoints = [
        {
            "address": address,
            "port": port,
            "protocol": protocol,
            "inner": f"127.0.0.{i}",
        }
        for i, (address, port, protocol) in enumerate(checked.remotes, start=2)
    ]
    credentials = definition["credentials"]
    command = arguments(
        "namespace",
        program=checked.program,
        device=device,
        pid_file=pid_file,
        log=log,
        hook=None,
        addresses=addresses,
        version=checked.version,
        management=(sock, "root") if credentials == "client" else None,
    )
    config = _input(
        result,
        tuple(
            (entry["inner"], entry["port"], entry["protocol"]) for entry in endpoints
        ),
        credentials,
    )
    payload = json.dumps(
        {
            "device": device,
            "program": command[0],
            "arguments": command[1:],
            "input": config,
            "endpoints": endpoints,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    prefix = (
        ["netns", "openvpn"]
        if netns._standin(env)
        else [*_local_command(), "agent", "namespace-openvpn"]
    )
    seconds = budget(len(endpoints))
    record = outer = None
    prepared = False
    cancel = signal.getsignal(signal.SIGTERM)
    try:
        with ExitStack() as resources:
            stream = _prepare_log(log, resources)
            offset = os.fstat(stream.fileno()).st_size
            _check_pid_file(pid_file)
            prepared = True
            ready.unlink(missing_ok=True)
            sock.unlink(missing_ok=True)
            _create_pid_file(pid_file)
            _waiting(name, seconds)
            # Own the outer half before handling a signal that cancels the start.
            with (
                cancel.defer()
                if isinstance(cancel, handoff._Cancellation)
                else nullcontext()
            ):
                outer = subprocess.Popen(
                    [*prefix, name, "--ready", str(ready)],
                    stdin=subprocess.PIPE,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    env=env,
                    bufsize=0,
                    start_new_session=True,
                )
            _handoff(outer, payload)
            try:
                helper = _wait_for_helper(name, ready, log, env)
            except ActionFailed:
                if outer.poll() is not None or _new_auth_failure(log, offset):
                    raise _startup_failure(name, log, offset) from None
                raise
            pid_deadline = time.monotonic() + paths.wait_limit(10, env)
            try:
                pid = _wait_for_pid(pid_file, log, offset, pid_deadline)
                if pid is None:
                    raise _startup_failure(name, log, offset)
                candidate = records.make_record(
                    definition,
                    pid=pid,
                    executable=checked.program,
                    interface=device,
                    pid_file=pid_file,
                    log=log,
                    user=pwd.getpwuid(os.getuid()).pw_name,
                    client=body["client"],
                    mode="namespace",
                    helper=helper,
                    addresses={
                        host: list(found) for host, found in checked.targets.items()
                    },
                    request=body["request"],
                    env=env,
                )
            except ActionFailed:
                raise _startup_failure(name, log, offset) from None
            if not _running(candidate, env):
                raise _startup_failure(name, log, offset)
            record = candidate
            _initial_credentials(sock, result, record, log, offset, env)
            _wait_for_routes(record, addresses, seconds, log, offset, env)
            try:
                _verify_namespace(record, list(addresses), env)
            except ActionFailed:
                if not _running(record, env):
                    raise _startup_failure(name, log, offset) from None
                raise
            if not _running(record, env):
                raise _startup_failure(name, log, offset)
            records.write(record, env)
            return record, offset
    except (ActionFailed, OSError, KeyboardInterrupt) as error:
        failure = error
        if isinstance(error, OSError):
            failure = (
                _startup_failure(name, log, offset)
                if outer is not None
                else _failure(
                    "start-failed", f"Cannot prepare OpenVPN for {name!r}. See {log}."
                )
            )
        try:
            with (
                handoff._signals(signal.SIG_IGN)
                if isinstance(cancel, handoff._Cancellation)
                else nullcontext()
            ):
                if record is not None:
                    _rollback_namespace(name, record, ready, env)
                if outer is not None:
                    _end_outer(outer, env)
                if prepared:
                    ready.unlink(missing_ok=True)
                    _remove(name, directory, env)
        except (ActionFailed, OSError) as cleanup:
            # Preserve the acquired identity for a later stop if rollback failed.
            if record is not None and (
                records.match(record, env).state == "running"
                or records.helper_state(record, env) == "running"
            ):
                records.write(record, env)
            _cleanup_failure(failure, cleanup, name, log)
        if failure is error:
            raise
        raise failure from None


def start(body: dict, result: login.LoginResult, env: Env) -> None:
    """Launch under the tunnel lock, then probe destinations."""
    with _change(env) as directory:
        checked = _check_start(body, env)
        if checked is None:
            raise _failure("tunnel-running", "The tunnel is already running.")
        launch = _launch_namespace if body["mode"] == "namespace" else _launch
        verified, offset = launch(body, result, directory, checked, env)
    definition = body["tunnel"]
    name, probes = definition["name"], definition["probes"]
    if verified["mode"] == "namespace":
        addresses = verified["addresses"]
        observed = (
            _inspect_namespace(verified, [], _probe_targets(addresses, probes), env)
            if probes
            else None
        )
        results = _probe_results(addresses, probes, observed)
    else:
        results = _probes(probes, env, verified=checked.targets)
    failed = [
        f"{host}:{port}"
        for (host, port), ok in zip(probes, results, strict=True)
        if not ok
    ]
    with _change(env) as directory:
        record = records.read(name, env)
        if record != verified:
            raise _failure(
                "start-failed", f"Tunnel {name!r} was stopped during startup."
            )
        if not _running(record, env):
            if record["mode"] == "namespace":
                _rollback_namespace(name, record, netns.ready_path(name, env), env)
            else:
                _require_no_link(record["interface"], _with_ip(checked.ip, env))
            _remove(name, directory, env)
            raise _startup_failure(name, directory / f"{name}.log", offset)
        if failed:
            output.warn(
                f"Tunnel {name!r} is degraded. "
                f"No TCP response from {', '.join(failed)}."
            )
        else:
            output.note(f"Tunnel {name!r} is up.")


def stop(name: str, record: records.TunnelRecord, env: Env) -> None:
    """Stop and remove an OpenVPN tunnel with the change lock already held."""
    running = _live_record(record, env)
    if record["mode"] == "namespace":
        _signal_stop(record, env)
        netns.ready_path(name, env).unlink(missing_ok=True)
    else:
        if running:
            _sudo(env, "-v")
            _signal_stop(running, env)
        ip = _ip_program(env)
        _require_no_link(record["interface"], _with_ip(ip, env))
    _remove(name, paths.state_dir(env) / "tunnels", env)
    output.note(f"Stopped {name!r}." if running else f"Tunnel {name!r} is not running.")
