"""Manage Lima's tailnet and observe Tailscale on any holder."""

from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import time
from collections.abc import Mapping
from functools import partial
from typing import TYPE_CHECKING

from .. import output, run
from ..config import duration_seconds
from ..errors import ActionFailed, Problem
from ..holder import interface
from . import handoff, openconnect

if TYPE_CHECKING:
    from ..config import Config

Env = Mapping[str, str]
START_TIMEOUT_ENV = "TUNNELHOLDER_TAILNET_START_TIMEOUT"
# A browser login with a second factor, or a tailnet that approves devices, takes time.
_ENROLL_TIMEOUT = 600
# OpenRC's status codes: 3 is stopped and 8 is starting, as during boot.
_SERVICE_STOPPED = 3
_SERVICE_STARTING = 8


def enroll_timeout(start_timeout: int) -> int:
    """Bound the foreground enrollment by ten minutes or a longer start timeout."""
    return max(_ENROLL_TIMEOUT, start_timeout)


def _approval(name: str, device: str, where: str) -> ActionFailed:
    return ActionFailed(
        Problem(
            "tailnet-approval",
            f"Tailscale{where} is waiting for approval of device {device!r} "
            "in the tailnet's admin console.",
            "Approve it there; it then connects without another login. "
            f"Check with th tunnel status {name}.",
        )
    )


def _up_flags(device: str) -> list[str]:
    return [
        f"--hostname={device}",
        "--accept-dns=false",
        "--accept-routes=false",
        "--advertise-routes=",
        "--advertise-exit-node=false",
        "--exit-node=",
        "--ssh=false",
    ]


def manual_up_command(device: str) -> str:
    """Format the command an operator can run on a user-managed holder."""
    return shlex.join(["sudo", "tailscale", "up", *_up_flags(device)])


def _check_channel(cancel=None) -> None:
    if (cancel and cancel.pending) or run.output_hung_up():
        raise handoff._Cancelled


def _pause(deadline: float) -> None:
    until = time.monotonic() + min(1, _remaining(deadline))
    while (left := until - time.monotonic()) > 0:
        _check_channel()
        time.sleep(min(handoff._POLL, left))


def _signal_command(child, sig, env):
    # Signal only this command's group, from outside it so sudo forwards TERM.
    try:
        os.killpg(child.pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        # sudo may exec the root command. Only its unreaped PID is ours.
        if child.args[0] == "sudo" and child.poll() is None:
            run.run(
                ["sudo", "-n", "kill", f"-{sig.name[3:]}", str(child.pid)],
                timeout=5,
                env=env,
                check=False,
            )


def _pending_command(cancel, argv, *, timeout, capture_output, check, input, **options):
    """Watch the SSH channel while draining status output or streaming enrollment."""
    if capture_output:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with cancel.defer():
        _check_channel(cancel)
        with subprocess.Popen(argv, process_group=0, **options) as child:
            deadline = time.monotonic() + timeout
            try:
                while True:
                    _check_channel(cancel)
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    try:
                        out, err = child.communicate(timeout=min(handoff._POLL, left))
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if child.returncode is None:
                    _signal_command(child, signal.SIGTERM, options["env"])
                    try:
                        child.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        _signal_command(child, signal.SIGKILL, options["env"])
            result = subprocess.CompletedProcess(argv, child.returncode, out, err)
        # Keep cancellation deferred because Popen.__del__ swallows exceptions.
        del child
        if check:
            result.check_returncode()
        return result


def _status(env: Env, timeout: float = 10, *, runner=subprocess.run) -> dict | None:
    result = run.run(
        ["tailscale", "status", "--json"],
        timeout=timeout,
        env=env,
        check=False,
        runner=runner,
    )
    if result.returncode:
        return None
    try:
        status = json.loads(result.stdout)
    except ValueError:
        return None
    if (
        isinstance(status, dict)
        and isinstance(status.get("BackendState"), str)
        and status["BackendState"]
    ):
        return status
    return None


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ActionFailed(
            Problem("tailnet-timeout", "Tailscale did not become ready.")
        )
    return remaining


def _ensure_service(deadline: float, env: Env, runner) -> None:
    command = ["sudo", "-n", "rc-service", "tailscale"]
    while True:
        result = run.run(
            [*command, "status"],
            timeout=_remaining(deadline),
            env=env,
            check=False,
            runner=runner,
        )
        if result.returncode != _SERVICE_STARTING:
            break
        _pause(deadline)
    if result.returncode == _SERVICE_STOPPED:
        result = run.run(
            [*command, "start"],
            timeout=_remaining(deadline),
            env=env,
            check=False,
            runner=runner,
        )
    if result.returncode:
        raise ActionFailed(
            Problem(
                "tailnet-service",
                "Could not check or start Tailscale on the holder.",
                # This runs on the holder, which does not know its name on the client.
                "On the holder, run sudo rc-service tailscale status. "
                "If Tailscale is not installed there, "
                "run th holder provision HOLDER on the client.",
            )
        )


def _wait_for_backend(deadline: float, env: Env, runner) -> str:
    while True:
        status = _status(env, timeout=min(10, _remaining(deadline)), runner=runner)
        state = status["BackendState"] if status else None
        if state in ("Running", "NeedsLogin", "Stopped", "NeedsMachineAuth"):
            return state
        # The daemon may still be creating its socket after OpenRC starts it.
        if state not in (None, "Starting", "NoState"):
            raise ActionFailed(
                Problem(
                    "tailnet-state",
                    "Could not observe a ready Tailscale service on the holder.",
                    "On the holder, run tailscale status.",
                )
            )
        _pause(deadline)


def _show_start(name: str, probes: list[dict]) -> None:
    failed = [f"{probe['host']}:{probe['port']}" for probe in probes if not probe["ok"]]
    if failed:
        output.warn(
            f"Tunnel {name!r} is degraded. No TCP response from {', '.join(failed)}."
        )
    else:
        output.note(f"Tunnel {name!r} is up.")


def holder_start(request_id: str, definition: dict, env: Env) -> None:
    """Claim a tailnet request and keep enrollment attached to this terminal."""
    try:
        timeout = int(env.get(START_TIMEOUT_ENV, "90"))
        if timeout <= 0:
            raise ValueError
    except ValueError:
        raise ActionFailed(
            Problem("tailnet-timeout", "Invalid Tailscale start timeout.")
        ) from None
    try:
        with handoff._operation() as (cancel, cleanup):
            with cancel.defer():
                interface.mark_request(request_id, "started", env)
                cleanup.callback(handoff._finish_request, request_id, env)
            deadline = time.monotonic() + timeout
            runner = partial(_pending_command, cancel)
            _ensure_service(deadline, env, runner)
            state = _wait_for_backend(deadline, env, runner)
            if state == "NeedsMachineAuth":
                raise _approval(definition["name"], definition["device"], "")
            if state in ("NeedsLogin", "Stopped"):
                run.run(
                    ["sudo", "-n", "tailscale", "up", *_up_flags(definition["device"])],
                    timeout=enroll_timeout(timeout),
                    env=env,
                    capture=False,
                    runner=runner,
                )
            _show_start(
                definition["name"], openconnect.report_probes(definition["probes"], env)
            )
    except handoff._Cancelled:
        raise ActionFailed(
            Problem("interrupted", "Tunnel start interrupted.")
        ) from None


def holder_stop(env: Env) -> None:
    """Disconnect from the tailnet and preserve the device's enrollment."""
    run.run(["sudo", "-n", "tailscale", "down"], timeout=30, env=env, capture=False)


def _peer_path(peer: dict) -> str:
    if not peer.get("Active"):
        return "unknown"
    if peer.get("CurAddr"):
        return "direct"
    if peer.get("PeerRelay"):
        return "peer relay"
    if region := peer.get("Relay"):
        return f"relay ({region})"
    return "unknown"


def report_tailnet(hosts: list[str], env: Env) -> dict | None:
    """Describe paths from the daemon's status without starting a service."""
    try:
        status = _status(env)
    except ActionFailed:
        return None
    if status is None:
        return None
    # Addresses and full machine names are unique; the OS host name is not, and a
    # short machine name is used only while no other peer shares it.
    peers, short = {}, {}
    entries = status.get("Peer")
    if isinstance(entries, dict):
        for peer in entries.values():
            if not isinstance(peer, dict):
                continue
            path = _peer_path(peer)
            ips = peer.get("TailscaleIPs")
            for address in ips if isinstance(ips, list) else ():
                if isinstance(address, str) and address:
                    peers[address.casefold()] = path
            if fqdn := _machine_name(peer).casefold():
                peers[fqdn] = path
                label = fqdn.partition(".")[0]
                short[label] = path if label not in short else None
    own_node = status.get("Self")
    device = None
    if isinstance(own_node, dict):
        device = _machine_name(own_node).partition(".")[0] or own_node.get("HostName")
    paths = {}
    for host in hosts:
        key = host.rstrip(".").casefold()
        paths[host] = peers.get(key) or short.get(key) or "unknown"
    return {
        "service": "running",
        "backend_state": status["BackendState"],
        "device": device if isinstance(device, str) and device else None,
        "paths": paths,
    }


def _machine_name(node: dict) -> str:
    """Return the node's full machine name from its DNSName, or an empty string."""
    name = node.get("DNSName")
    return name.rstrip(".") if isinstance(name, str) else ""


def observe(
    config: Config,
    name: str,
    holder: str,
    env: Env,
    *,
    batch: bool = False,
    no_input: bool = False,
    timeout: float = 180,
) -> dict:
    """Read the backend, paths and probes for a tailnet without logging in."""
    definition = interface.build_definition(config, name, holder)
    payload = {
        "interface": interface.INTERFACE_VERSION,
        "sections": ["probes", "tailnet"],
        "context": None,
        "tunnels": [name],
        "hosts": definition["hosts"],
        "probes": definition["probes"],
    }
    code, report = interface.run_session(
        config,
        holder,
        "report",
        payload=payload,
        read_only=True,
        batch=batch,
        no_input=no_input,
        timeout=timeout,
        env=env,
    )
    if code == 255 and config.holders[holder].kind != "local":
        raise ActionFailed(
            Problem("holder-unreachable", f"Holder {holder!r} is unreachable.")
        )
    if code or report is None:
        raise ActionFailed(
            Problem(
                "tailnet-status",
                f"Could not read Tailscale status on {holder!r} (exit {code}).",
            )
        )
    return report


def client_start(
    config: Config,
    name: str,
    holder: str,
    *,
    replace: bool,
    no_input: bool = False,
    env: Env,
) -> int:
    target = config.holders[holder]
    if target.kind != "lima":
        interface.check_hello(
            config, holder, read_only=True, no_input=no_input, env=env
        )
        report = observe(config, name, holder, env, no_input=no_input)
        tailnet = report["tailnet"]
        if tailnet and tailnet["backend_state"] == "Running":
            _show_start(name, report["probes"])
            return 0
        device = interface.build_definition(config, name, holder)["device"]
        if tailnet and tailnet["backend_state"] == "NeedsMachineAuth":
            raise _approval(name, device, f" on {holder!r}")
        command = manual_up_command(device)
        state = tailnet["backend_state"] if tailnet else "unavailable"
        raise ActionFailed(
            Problem(
                "tailnet-state",
                f"Tailscale is {state} on {holder!r}.",
                f"On the holder, run {command}.",
            )
        )

    payload = interface.request_payload(config, name, holder, replace=replace)
    interface.check_hello(config, holder, no_input=no_input, env=env)
    code, reply = interface.run_session(
        config, holder, "request", payload=payload, no_input=no_input, env=env
    )
    if code or reply is None:
        raise handoff._refused_request(reply or {}, name, holder)
    start_timeout = duration_seconds(target.start_timeout)
    return handoff.run_terminal_session(
        config,
        holder,
        "start",
        reply["request"],
        tailnet_start_timeout=start_timeout,
        # The holder's wait and its enrollment, with a minute for the session.
        timeout=start_timeout + enroll_timeout(start_timeout) + 60,
        no_input=no_input,
        env=env,
    )
