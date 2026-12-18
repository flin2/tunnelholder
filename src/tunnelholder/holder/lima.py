"""Manage Lima instances and check holder reachability."""

import base64
import json
import os
import re
import time
from collections.abc import Mapping
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import NamedTemporaryFile

from .. import output, paths
from ..config import Config, duration_seconds
from ..errors import ActionFailed, Problem
from ..guest import render_lima
from ..run import find_program, run, ssh_command
from .interface import ssh_options

_INSPECT_TIMEOUT = 10
_SSH_TIMEOUT = 20
_POLL_INTERVAL = 2
_SSH_OPTIONS = (
    "-S",
    "none",
    "-o",
    "ControlMaster=no",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=5",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=2",
)
_HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
# The first Lima with the Alpine 3.23 base template the definition names.
_MINIMUM_LIMA = (2, 1, 2)
_INSTALL_LIMA = "Install Lima 2.1.2 or newer (on macOS, run brew install lima)."
# limactl start downloads the image (about 230 MB) and then waits for the new guest
# for Lima's default of 10 minutes; the whole command gets 20 minutes.
_CREATE_TIMEOUT = 20 * 60


def _limactl(env: Mapping[str, str]) -> str:
    if paths.test_enabled(env):
        home = paths._home(env)
        paths._inside_home(Path(env.get("LIMA_HOME") or home / ".lima"), home)
    program = find_program(
        "limactl", extra_dirs=("/opt/homebrew/bin", "/usr/local/bin"), env=env
    )
    if program is None:
        raise ActionFailed(
            Problem("missing-lima", "limactl was not found.", _INSTALL_LIMA)
        )
    try:
        version = run([program, "--version"], timeout=_INSPECT_TIMEOUT, env=env).stdout
        match = re.search(r"(?<!\S)v?(\d+)\.(\d+)(?:\.(\d+))?(?=[\s+\-]|$)", version)
        if match and tuple(int(part or 0) for part in match.groups()) >= _MINIMUM_LIMA:
            return program
    except ActionFailed as error:
        raise ActionFailed(
            Problem("lima-version", "Could not read the Lima version.", _INSTALL_LIMA)
        ) from error
    raise ActionFailed(
        Problem(
            "lima-version",
            f"Lima 2.1.2 or newer is required. Found {version.strip()!r}.",
            _INSTALL_LIMA,
        )
    )


def instance_state(name: str, env: Mapping[str, str] = os.environ) -> str | None:
    """Read the Lima state, returning None only for an absent instance."""
    return _read_state(name, _limactl(env), env, verify_absence=True)


def report_state(name: str, env: Mapping[str, str]) -> str:
    """Classify a Lima holder before requesting a status report over SSH."""
    state = instance_state(name, env)
    if state is None:
        return "missing"
    if state not in {"Running", "Stopped"}:
        raise ActionFailed(instance_state_problem(name, state))
    return state.lower()


def _read_state(
    name: str, program: str, env: Mapping[str, str], *, verify_absence: bool = False
) -> str | None:
    instance = f"th-{name}"
    try:
        reply = run(
            [program, "list", "--format", "{{.Status}}", instance],
            timeout=_INSPECT_TIMEOUT,
            env=env,
            check=False,
        )
        if reply.returncode == 0:
            return reply.stdout.strip() or None
        # Lima also exits 1 for an unmatched name. Confirm absence by name alone.
        if verify_absence and reply.returncode == 1 and not reply.stdout.strip():
            names = run([program, "list", "--quiet"], timeout=_INSPECT_TIMEOUT, env=env)
            if instance not in names.stdout.splitlines():
                return None
    except ActionFailed:
        pass
    if verify_absence:
        raise ActionFailed(instance_state_problem(name, None))
    return None


def _action(argv: list, timeout: float, env: Mapping[str, str]) -> CompletedProcess:
    """Run a limactl action, keeping the end of its standard error on failure."""
    result = run(argv, timeout=timeout, env=env, check=False)
    if result.returncode:
        verb = next(arg for arg in argv[1:] if not arg.startswith("-"))
        message = f"limactl {verb} exited with code {result.returncode}."
        detail = " ".join(result.stderr.strip().splitlines()[-5:])
        raise ActionFailed(
            Problem("lima-failed", f"{message} {detail}" if detail else message)
        )
    return result


def instance_state_problem(name: str, state: str | None) -> Problem:
    instance = f"th-{name}"
    message = (
        f"Could not observe Lima instance {instance!r}."
        if state is None
        else f"Lima instance {instance!r} is in state {state!r}."
    )
    return Problem("lima-state", message, f"Inspect it with limactl list {instance}.")


def _action_state(name: str, env: Mapping[str, str], limactl: str) -> str:
    state = _read_state(name, limactl, env)
    if state not in {"Running", "Stopped"}:
        raise ActionFailed(instance_state_problem(name, state))
    return state


def _ssh(
    alias: str, command: list[str], env: Mapping[str, str], timeout: float
) -> CompletedProcess:
    argv, _ = ssh_command([*_SSH_OPTIONS, alias, *command], env)
    return run(argv, timeout=timeout, env=env, check=False)


def probe_holder(
    config: Config,
    name: str,
    env: Mapping[str, str] = os.environ,
    *,
    timeout: float = _SSH_TIMEOUT,
) -> bool:
    """Check reachability once. A local holder is reachable in the current process."""
    holder = config.holders[name]
    if holder.kind == "local":
        return True
    alias = name if holder.kind == "lima" else holder.ssh
    assert alias is not None
    try:
        return _ssh(alias, ["true"], env, timeout).returncode == 0
    except ActionFailed as error:
        if error.problems[0].code == "timeout":
            return False
        raise


def _start_timeout(config: Config, name: str) -> int:
    timeout = config.holders[name].start_timeout
    assert timeout is not None
    return duration_seconds(timeout)


def _poll_delay(deadline: float) -> None:
    time.sleep(min(_POLL_INTERVAL, max(0, deadline - time.monotonic())))


def wait_for_running(
    config: Config,
    name: str,
    env: Mapping[str, str] = os.environ,
    *,
    deadline: float | None = None,
) -> None:
    """Wait for a starting or running Lima holder's SSH, within a monotonic deadline."""
    if deadline is None:
        deadline = time.monotonic() + _start_timeout(config, name)
    while (remaining := deadline - time.monotonic()) > 0:
        if probe_holder(config, name, env, timeout=min(_SSH_TIMEOUT, remaining)):
            return
        _poll_delay(deadline)
    raise ActionFailed(
        Problem(
            "holder-unreachable",
            f"Management SSH for holder {name!r} did not become reachable.",
            f"Inspect it with ssh {name}.",
        )
    )


def _tailnet_ssh(
    name: str, command: list[str], env: Mapping[str, str], deadline: float
) -> CompletedProcess:
    remaining = deadline - time.monotonic()
    if remaining > 0:
        return _ssh(name, command, env, min(_SSH_TIMEOUT, remaining))
    raise ActionFailed(
        Problem("tailnet-timeout", f"Tailscale did not become ready on {name!r}.")
    )


def _wait_for_tailnet(
    config: Config, name: str, env: Mapping[str, str], deadline: float
) -> None:
    tunnel = next(
        (
            tunnel
            for tunnel in config.tunnels_expected_on(name)
            if config.tunnels[tunnel].kind == "tailscale"
        ),
        None,
    )
    if tunnel is None:
        return
    # These sessions run sudo, so the alias must reach this holder's guest.
    ssh_options(config, name, read_only=True, env=env)
    service = ["sudo", "-n", "rc-service", "tailscale"]
    # OpenRC's status 8 means starting, as while the guest boots: ask again.
    while (
        status := _tailnet_ssh(name, [*service, "status"], env, deadline).returncode
    ) == 8:
        _poll_delay(deadline)
    if status == 3:
        status = _tailnet_ssh(name, [*service, "start"], env, deadline).returncode
    if status != 0:
        raise ActionFailed(
            Problem(
                "tailnet-service",
                f"Could not check or start Tailscale on {name!r}.",
                f"If Tailscale is not installed there, run th holder provision {name}.",
            )
        )

    while True:
        reply = _tailnet_ssh(name, ["tailscale", "status", "--json"], env, deadline)
        try:
            state = json.loads(reply.stdout)["BackendState"]
        except (json.JSONDecodeError, TypeError, KeyError):
            state = None
        if state == "Running" and reply.returncode == 0:
            return
        if state in ("NeedsLogin", "Stopped"):
            raise ActionFailed(
                Problem(
                    "tailnet-login",
                    f"Tailscale is {state} on {name!r}.",
                    f"Run th tunnel up {tunnel} --on {name}.",
                )
            )
        if state == "NeedsMachineAuth":
            raise ActionFailed(
                Problem(
                    "tailnet-approval",
                    f"Tailscale on {name!r} is waiting for approval of the device "
                    "in the tailnet's admin console.",
                    "Approve it there; it then connects without another login. "
                    f"Check with th tunnel status {tunnel}.",
                )
            )
        # Before the daemon's socket exists, the status gives no JSON.
        if state not in (None, "Starting", "NoState"):
            raise ActionFailed(
                Problem(
                    "tailnet-state",
                    f"Could not observe a ready Tailscale service on {name!r}.",
                    f"Inspect it with ssh {name} tailscale status.",
                )
            )
        _poll_delay(deadline)


def _stop(name: str, program: str, env: Mapping[str, str], timeout: int) -> None:
    instance = f"th-{name}"
    try:
        _action([program, "stop", "--tty=false", instance], timeout, env)
    except ActionFailed as error:
        if error.problems[0].code != "timeout":
            raise
        state = _read_state(name, program, env)
        detail = f"Last observed state was {state}." if state else "State is unknown."
        raise ActionFailed(
            Problem(
                "lima-stop-timeout",
                f"Stopping {instance} timed out. {detail}",
                f"To force a stop manually, run limactl stop --force {instance}.",
            )
        ) from error


def start_instance(
    config: Config, name: str, env: Mapping[str, str], *, restart: bool = False
) -> None:
    program = _limactl(env)
    state = _action_state(name, env, program)
    timeout = _start_timeout(config, name)
    if restart and state == "Running":
        _stop(name, program, env, timeout)
        state = "Stopped"
    deadline = time.monotonic() + timeout
    if state == "Stopped":
        _action(
            [
                program,
                "--log-level=warn",
                "start",
                "--tty=false",
                f"--timeout={timeout}s",
                f"th-{name}",
            ],
            max(0, deadline - time.monotonic()),
            env,
        )
    wait_for_running(config, name, env, deadline=deadline)
    _wait_for_tailnet(config, name, env, deadline)


def stop_instance(config: Config, name: str, env: Mapping[str, str]) -> None:
    program = _limactl(env)
    if _action_state(name, env, program) == "Running":
        _stop(name, program, env, _start_timeout(config, name))


def _write_private(path: Path, content: bytes) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
        temporary.replace(path)
    except OSError as error:
        raise _file_error(path, error) from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _file_error(path: Path, error: OSError) -> ActionFailed:
    return ActionFailed(
        Problem("holder-file", f"Cannot access {path}: {error.strerror}.")
    )


def _known_hosts_path(name: str, env: Mapping[str, str]) -> Path:
    path = paths.ssh_known_hosts_path(name, env)
    if paths.test_enabled(env):
        paths._inside_home(path, paths._home(env))
    return path


def _pin_host_key(path: Path, alias: str, public_key: str) -> bool:
    fields = public_key.split()
    try:
        valid = (
            len(fields) >= 2
            and fields[0] == "ssh-ed25519"
            and base64.b64decode(fields[1], validate=True)
            and len(public_key.strip().splitlines()) == 1
        )
    except ValueError:
        valid = False
    if not valid:
        raise ActionFailed(
            Problem("lima-host-key", f"Invalid Ed25519 host key from th-{alias}.")
        )

    paths.private_dir(path.parent)
    try:
        previous = path.read_bytes()
    except FileNotFoundError:
        previous = b""
    except OSError as error:
        raise _file_error(path, error) from error

    alias_bytes = alias.encode("ascii").lower()
    replaced = False
    kept = []
    for line in previous.splitlines(keepends=True):
        match = re.match(rb"([ \t]*)([^ \t\r\n]+)([ \t].*)", line)
        if match:
            hosts = match[2].split(b",")
            others = [host for host in hosts if host.lower() != alias_bytes]
            if len(others) != len(hosts):
                replaced = True
                if others:
                    kept.append(match[1] + b",".join(others) + line[match.end(2) :])
                continue
        kept.append(line)
    content = b"".join(kept)
    if content and not content.endswith(b"\n"):
        content += b"\n"
    _write_private(path, content + f"{alias} {fields[0]} {fields[1]}\n".encode("ascii"))
    return replaced


def create_instance(config: Config, name: str, env: Mapping[str, str]) -> None:
    program = _limactl(env)
    instance = f"th-{name}"
    if _read_state(name, program, env) is not None:
        raise ActionFailed(
            Problem("lima-exists", f"Lima instance {instance!r} already exists.")
        )
    definition = render_lima(config, name)
    pinned = _known_hosts_path(name, env)
    # Provisioning needs the alias, so check it before building anything.
    ssh_options(config, name, read_only=True, env=env)
    path = paths.private_dir(paths.state_dir(env)) / f"{instance}.yaml"
    _write_private(path, definition.encode("utf-8"))
    try:
        _action(
            [program, "--log-level=warn", "start", f"--name={instance}"]
            + ["--tty=false", path],
            _CREATE_TIMEOUT,
            env,
        )
        key = _action([program, "shell", instance, "cat", _HOST_KEY], _SSH_TIMEOUT, env)
        replaced = _pin_host_key(pinned, name, key.stdout)
    except ActionFailed as error:
        # Once the start began, the instance may exist, and create refuses it.
        problem = error.problems[0]
        raise ActionFailed(
            Problem(
                problem.code,
                problem.message,
                f"Remove what remains with th holder delete {name}, "
                f"then run th holder create {name} again.",
            )
        ) from error
    if replaced:
        output.out(f"Replaced the pinned host key for {name!r} in {pinned}.")
    output.out(f"Created {instance} and pinned its host key.")


def delete_instance(config: Config, name: str, env: Mapping[str, str]) -> None:
    program = _limactl(env)
    state = _action_state(name, env, program)
    pinned = _known_hosts_path(name, env)
    if state == "Running":
        _stop(name, program, env, _start_timeout(config, name))
    _action([program, "delete", f"th-{name}"], _INSPECT_TIMEOUT, env)
    try:
        pinned.unlink(missing_ok=True)
    except OSError as error:
        raise _file_error(pinned, error) from error
    output.out(f"Deleted th-{name}.")
