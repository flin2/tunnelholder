"""Pass a VPN login result from the client to the holder's terminal session."""

from __future__ import annotations

import dataclasses
import errno
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING

from .. import output, paths, run
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import interface
from ..holder.provision import require_lima_tun
from . import answer, credentials, login, ovpn

if TYPE_CHECKING:
    from ..config import Config

_SIGNALS = (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)
_POLL = 0.05
_READ_WAIT = 300
_OPEN_WAIT = 60
_MAX_RESULT = login.MAX_OUTPUT_BYTES
_HELPER_FAILED = "The login helper failed or the login window was closed."
_INTERRUPTED = "Tunnel start interrupted."
_ERROR_PREFIX = b"error: "
# A terminal echoes a control key, such as Ctrl-C, as a caret and a character.
_CONTROL_ECHO = re.compile(rb"\^[?@-_]")


class _Cancelled(KeyboardInterrupt):
    pass


class _Cancellation:
    """Defer cancellation until the caller owns and can clean up a new resource."""

    deferred = False
    pending = False

    def __call__(self, signum, frame):
        if self.deferred:
            self.pending = True
        else:
            raise _Cancelled

    @contextmanager
    def defer(self):
        self.deferred = True
        try:
            yield
        finally:
            self.deferred = False
            if self.pending:
                raise _Cancelled


@contextmanager
def _signals(handler, signals=_SIGNALS):
    previous = {sig: signal.signal(sig, handler) for sig in signals}
    try:
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)


@contextmanager
def _operation():
    cancellation = _Cancellation()
    cleanup = ExitStack()
    with _signals(cancellation):
        try:
            yield cancellation, cleanup
        finally:
            with _signals(signal.SIG_IGN):
                cleanup.close()


def _failure(code: str, message: str) -> ActionFailed:
    return ActionFailed(Problem(code, message))


def _fifo_path(body: dict, request_id: str, env: Mapping[str, str]) -> Path:
    directory = paths.private_dir(paths.runtime_dir(env))
    return directory / f"{body['tunnel']['name']}.{request_id}"


def _read_output(
    fd: int, deadline: float | None, *, start=None, watch_hangup: bool = False
) -> bytes:
    data = bytearray()
    while start is None or start.poll() is None:
        if deadline is None:
            wait = _POLL
        else:
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise _failure(
                    "login-timeout", "Timed out waiting for the login result."
                )
        if watch_hangup:
            if run.output_hung_up():
                raise _Cancelled
            wait = min(wait, _POLL)
        # Not poll: on macOS it is built on kqueue, which gives a FIFO's reader no
        # event when the last writer closes, so the end of the result never came.
        if not select.select([fd], [], [], max(0.001, wait))[0]:
            continue
        try:
            chunk = os.read(fd, min(65536, _MAX_RESULT + 1 - len(data)))
        except BlockingIOError:
            continue
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > _MAX_RESULT:
            raise _failure("login-size", "Login output exceeds 1 MiB.")
    return b""


def _finish_request(request_id: str, env: Mapping[str, str]) -> None:
    try:
        interface.mark_request(request_id, "ended", env)
    finally:
        interface.remove_request(request_id, env)


def _sudo(args: list[str], env: Mapping[str, str]) -> None:
    message = "Sudo failed. Nothing was changed."
    try:
        completed = run.run(
            ["sudo", *args], timeout=120, env=env, capture=False, check=False
        )
    except (ActionFailed, OSError) as failure:
        raise _failure("sudo-failed", message) from failure
    if completed.returncode:
        raise _failure("sudo-failed", message)


def start_tunnel(body: dict, result: login.LoginResult, env: Mapping[str, str]) -> None:
    """Hook for the holder's start, including replacement and verification."""
    if executable := paths.test_start_program(env):
        child = subprocess.run(
            [executable, body["tunnel"]["name"]],
            input=login.canonical(result),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            check=False,
        )
        if child.returncode:
            raise _failure("test-start", "The test start program failed.")
        return
    from . import openconnect, openvpn

    if body["tunnel"]["kind"] == "openvpn":
        openvpn.start(body, result, env)
    else:
        openconnect.start(body, result, env)


def holder_start(request_id: str, env: Mapping[str, str] = os.environ) -> None:
    """Claim one request and keep its terminal through the start."""
    try:
        with _operation() as (cancel, cleanup):
            body = interface.load_request(request_id, env)
            with cancel.defer():
                interface.mark_request(request_id, "started", env)
                cleanup.callback(_finish_request, request_id, env)
            running, problems = interface.preflight(body, env)
            if problems:
                raise ActionFailed(problems)
            if running and not body["replace"]:
                raise _failure("tunnel-running", "The tunnel is already running.")

            system = body["mode"] == "system"
            if system:
                _sudo(["-v"], env)
            fifo = _fifo_path(body, request_id, env)
            with cancel.defer():
                mask = os.umask(0o077)
                try:
                    os.mkfifo(fifo, 0o600)
                finally:
                    os.umask(mask)
                cleanup.callback(fifo.unlink, missing_ok=True)
            with os.fdopen(
                os.open(fifo, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW),
                "rb",
                buffering=0,
            ) as stream:
                _require_fifo(os.fstat(stream.fileno()))
                deadline = time.monotonic() + paths.wait_limit(_READ_WAIT, env)
                # A feed can open immediately after ready returns.
                interface.mark_request(request_id, "sudo-passed", env)
                raw = _read_output(
                    stream.fileno(), deadline, watch_hangup=not os.isatty(1)
                )
            if not raw and body["tunnel"]["kind"] != "openvpn":
                raise _failure("login-empty", "The login window was closed.")

            result = login.parse(raw, body["tunnel"])
            with _signals(signal.SIG_IGN, (signal.SIGINT, signal.SIGHUP)):
                if system:
                    _sudo(["-n", "-v"], env)
                body["request"] = request_id
                start_tunnel(body, result, env)
    except _Cancelled:
        raise _failure("interrupted", _INTERRUPTED) from None
    except OSError:
        raise _failure("login-handoff", "The holder login handoff failed.") from None


def _require_fifo(info: os.stat_result) -> None:
    if (
        not stat.S_ISFIFO(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.getuid()
    ):
        raise _failure("login-fifo", "The login FIFO must be private and owned.")


def _open_writer(fifo: Path, env: Mapping[str, str]) -> int:
    deadline = time.monotonic() + paths.wait_limit(_OPEN_WAIT, env)
    while True:
        try:
            return os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except OSError as failure:
            if failure.errno not in (errno.ENOENT, errno.ENXIO):
                raise
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _failure("feed-timeout", "No start session is waiting for login.")
        time.sleep(min(_POLL, remaining))


def holder_feed(request_id: str, env: Mapping[str, str] = os.environ) -> None:
    """Read stdin, then deliver it to the request's waiting reader."""
    try:
        raw = sys.stdin.buffer.read(_MAX_RESULT + 1)
        if len(raw) > _MAX_RESULT:
            raise _failure("login-size", "Login output exceeds 1 MiB.")
        body = interface.load_request(request_id, env)
        fifo = _fifo_path(body, request_id, env)
        fd = _open_writer(fifo, env)
        try:
            _require_fifo(os.fstat(fd))
            poller = select.poll()
            poller.register(fd, select.POLLOUT)
            deadline = time.monotonic() + paths.wait_limit(_READ_WAIT, env)
            remaining = memoryview(raw)
            while remaining:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    raise _failure(
                        "feed-timeout", "Timed out sending the login result."
                    )
                if poller.poll(max(1, int(wait * 1000))):
                    try:
                        remaining = remaining[os.write(fd, remaining) :]
                    except BlockingIOError:
                        continue
        finally:
            os.close(fd)
        if not raw:
            raise _failure("login-empty", "The client sent no login result.")
    except OSError:
        raise _failure("login-handoff", "Could not send the login result.") from None


def _background(message: str) -> None:
    print(message, file=sys.stderr, end="\r\n", flush=True)


def _kill_group(pid: int, sig: int) -> bool:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        return False
    except PermissionError:
        # macOS fails with EPERM, not ESRCH, once the group holds only zombies,
        # as after the helper exits and before it is reaped. The group is the
        # helper's own session, started by this user, so no member is left to
        # signal; the caller's wait reaps the helper.
        return False
    return True


def _stop_helper(helper: subprocess.Popen) -> None:
    helper.poll()
    if _kill_group(helper.pid, signal.SIGTERM):
        deadline = time.monotonic() + 3
        while _kill_group(helper.pid, 0):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(_POLL, remaining))
            helper.poll()
        _kill_group(helper.pid, signal.SIGKILL)
    helper.wait()


def _end_start(start: subprocess.Popen) -> None:
    if start.poll() is None:
        # The holder cancels an unfinished login and ignores HUP during start.
        start.send_signal(signal.SIGHUP)
    start.wait()


def _end_feed(feed: subprocess.Popen) -> None:
    if feed.poll() is None:
        feed.kill()
    feed.wait()


def _session(
    config,
    holder_name,
    verb,
    argument,
    env,
    *,
    kind=None,
    tailnet_start_timeout=None,
    no_input=False,
    **kwargs,
):
    argv = interface.session_args(
        config,
        holder_name,
        verb,
        argument,
        kind=kind,
        tailnet_start_timeout=tailnet_start_timeout,
        no_input=no_input,
        env=env,
    )
    if no_input and verb in {"start", "stop"}:
        kwargs["stdin"] = subprocess.DEVNULL
        if config.holders[holder_name].kind == "local":
            env = interface.local_start_stop_env(env)
    executable = None
    if argv[0] == "ssh":
        executable = run.find_program("ssh", env=env)
        if executable is None:
            raise _failure("missing-program", "Program 'ssh' was not found.")
    return subprocess.Popen(argv, executable=executable, env=env, **kwargs)


def _write_terminal(destination, data):
    if data:
        if stream := getattr(destination, "buffer", None):
            stream.write(data)
            stream.flush()
        else:
            destination.write(os.fsdecode(bytes(data)))
            destination.flush()


def _relay_terminal(source, destination, diagnostic):
    """Relay prompts immediately and save the holder CLI's final error and fix.

    The error starts a line or follows a control key's echo, such as `^C`, which a
    remote terminal prints in front of it with any keys typed before.
    """
    pending = b""
    boundary = True  # Whether the holder's error may start here.
    with source:
        while chunk := source.read1(65536):
            lines = (pending + chunk).splitlines(keepends=True)
            pending = b""
            forwarded = bytearray()
            for line in lines:
                if diagnostic:
                    diagnostic.extend(line)
                    continue
                starts = [0] if boundary else []
                starts += [match.end() for match in _CONTROL_ECHO.finditer(line)]
                if error := [s for s in starts if line.startswith(_ERROR_PREFIX, s)]:
                    forwarded.extend(line[: error[0]])
                    diagnostic.extend(line[error[0] :])
                    continue
                keep = len(line)
                if not line.endswith((b"\r", b"\n")):
                    # The prefix and a control key's echo may span reads.
                    if starts and _ERROR_PREFIX.startswith(line[starts[-1] :]):
                        keep = starts[-1]
                    elif line.endswith(b"^"):
                        keep -= 1
                forwarded.extend(line[:keep])
                pending = line[keep:]
                boundary = line.endswith((b"\r", b"\n")) or keep in starts
            _write_terminal(destination, forwarded)
        _write_terminal(destination, pending)


class _TerminalDiagnostics:
    def __init__(self):
        self.stdout = bytearray()
        self.stderr = bytearray()

    def failure(self) -> ActionFailed | None:
        problems = []
        for diagnostic in (self.stdout, self.stderr):
            # With an SSH terminal, the holder's stderr arrives on stdout.
            if not diagnostic:
                continue
            text = os.fsdecode(bytes(diagnostic)).replace("\r\n", "\n")
            for block in text.removeprefix("error: ").split("\nerror: "):
                message, _, fix = block.rstrip("\n").partition("\n")
                problems.append(Problem("holder-action", message, fix or None))
        return ActionFailed(problems) if problems else None

    def replay(self) -> None:
        _write_terminal(output.relay_stream(), self.stdout)
        _write_terminal(sys.stderr, self.stderr)


@contextmanager
def _terminal_session(
    config, holder_name, verb, argument, env, *, no_input=False, **options
):
    diagnostics = _TerminalDiagnostics()
    with ExitStack() as cleanup:
        child = cleanup.enter_context(
            _session(
                config,
                holder_name,
                verb,
                argument,
                env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                no_input=no_input,
                **options,
            )
        )
        for source, destination, diagnostic in (
            (child.stdout, output.relay_stream(), diagnostics.stdout),
            (child.stderr, sys.stderr, diagnostics.stderr),
        ):
            reader = Thread(
                target=_relay_terminal, args=(source, destination, diagnostic)
            )
            reader.start()
            cleanup.callback(reader.join)
        cleanup.callback(_end_start, child)
        yield child, diagnostics


def run_terminal_session(
    config, holder_name, verb, argument, *, env, timeout=180, no_input=False, **options
):
    """Run a terminal session, raising its reported failure if it gave one."""
    with _terminal_session(
        config, holder_name, verb, argument, env, no_input=no_input, **options
    ) as (
        child,
        diagnostics,
    ):
        try:
            status = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            program = child.args[0]
            raise _failure(
                "timeout",
                f"Program {program!r} exceeded the {timeout:g}-second time limit.",
            ) from None
    if not status:
        diagnostics.replay()
    elif failure := diagnostics.failure():
        raise failure
    return status


def _login_result(definition, command, start, cancel, cleanup) -> bytes:
    reported = _failure("login-failed", _HELPER_FAILED)
    try:
        argv, child_env = command
        with cancel.defer():
            helper = subprocess.Popen(
                argv,
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                # Some helper diagnostics include the cookie.
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            cleanup.enter_context(helper)
            cleanup.callback(_stop_helper, helper)
        raw = _read_output(helper.stdout.fileno(), None, start=start)
        while start.poll() is None:
            try:
                status = helper.wait(timeout=_POLL)
            except subprocess.TimeoutExpired:
                continue
            if status == 0 and raw:
                notices: list[str] = []
                result = login.parse(raw, definition, note=notices.append)
                for message in notices:
                    _background(message)
                return login.canonical(result)
            break
    except ActionFailed as failure:
        # These messages, the parser's included, hold no values from the result.
        reported = failure
    except OSError:
        pass
    if start.poll() is None:
        raise reported
    return b""


def _feed_session(
    config,
    holder_name,
    request_id,
    env,
    data,
    start,
    cancel,
    cleanup,
    *,
    no_input=False,
):
    """Send the login result and wait for the start if the holder received it."""
    with cancel.defer():
        feed = _session(
            config,
            holder_name,
            "feed",
            request_id,
            env,
            no_input=no_input,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cleanup.enter_context(feed)
        cleanup.callback(_end_feed, feed)
        fd = feed.stdin.fileno()
        os.set_blocking(fd, False)
    deadline = (
        time.monotonic()
        + paths.wait_limit(_OPEN_WAIT, env)
        + paths.wait_limit(_READ_WAIT, env)
        + 5
    )
    data = memoryview(data)
    offset = 0
    while True:
        with cancel.defer():
            if offset < len(data) and select.select([], [fd], [], _POLL)[1]:
                try:
                    offset += os.write(fd, data[offset:])
                except BlockingIOError:
                    pass
                except BrokenPipeError:
                    offset = len(data)
            if offset == len(data):
                feed.stdin.close()
                try:
                    status = feed.wait(timeout=_POLL)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    if data and status == 0:
                        # The local holder now ignores the terminal's Ctrl-C.
                        with _signals(signal.SIG_IGN):
                            cancel.pending = False
                            start.wait()
                    elif data and status and start.poll() is None:
                        # The cleanup ends the start, which would wait for its limit.
                        raise _failure(
                            "feed-failed", "Could not send the login result."
                        )
                    return
        if start.poll() is not None:
            return
        if time.monotonic() >= deadline:
            raise _failure("feed-timeout", "Timed out sending the login result.")


def _refused_request(reply: dict, name: str, holder: str) -> ActionFailed:
    problems = reply.get("problems")
    if (
        isinstance(problems, list)
        and problems
        and all(
            isinstance(problem, dict)
            and problem.keys() == {"code", "message", "fix"}
            and isinstance(problem["code"], str)
            and isinstance(problem["message"], str)
            and (problem["fix"] is None or isinstance(problem["fix"], str))
            for problem in problems
        )
    ):
        down = f"th tunnel down {name} --on {holder}"
        fixes = {
            "tunnel-other-mode": down,
            "openvpn-replace": f"{down}, then th tunnel up {name} --on {holder}",
        }
        return ActionFailed(
            Problem(p["code"], p["message"], fixes.get(p["code"], p["fix"]))
            for p in problems
        )
    return _failure("request-failed", "The holder refused the tunnel request.")


def _request(config, holder_name, tunnel_name, payload, env, *, no_input):
    status, reply = interface.run_session(
        config,
        holder_name,
        "request",
        payload=payload,
        no_input=no_input,
        env=env,
    )
    if reply is None:
        raise _failure("holder-reply", "The holder returned an invalid request reply.")
    if status:
        raise _refused_request(reply, tunnel_name, holder_name)
    return reply


def _running_note(name, holder, openvpn):
    up = f"th tunnel up {name} --on {holder}"
    if openvpn:
        fix = f"Run th tunnel down {name} --on {holder}, then {up}, to restart it."
    else:
        fix = f"Run {up} --replace to replace it."
    output.note(f"Tunnel {name!r} is already running. {fix}")


def _helper_record(config, holder, name, env, **options):
    status, report = interface.run_session(
        config,
        holder,
        "report",
        payload={
            "interface": interface.INTERFACE_VERSION,
            "sections": ["tunnels"],
            "context": None,
            "tunnels": [name],
            "hosts": [],
            "probes": [],
        },
        read_only=True,
        env=env,
        **options,
    )
    if status or report is None or not isinstance(report.get("tunnels"), list):
        return None
    for entry in report["tunnels"]:
        if (
            isinstance(entry, dict)
            and entry.get("name") == name
            and entry.get("process") == "running"
        ):
            record = entry.get("record")
            break
    else:
        return None
    if not isinstance(record, dict):
        return None
    definition, request = record.get("definition"), record.get("request")
    if (
        not isinstance(definition, dict)
        or definition.get("kind") != "openvpn"
        or definition.get("credentials") != "client"
        or not isinstance(request, str)
        or interface._ID.fullmatch(request) is None
    ):
        return None

    return record


def _resume_helper(
    config, holder, name, tunnel, profile, remotes, env, cancel, collected, *, no_input
):
    record = _helper_record(config, holder, name, env, no_input=no_input)
    if record is None or record["definition"].get("remotes") != remotes:
        return False
    request = record["request"]
    previous, state = answer.helper_snapshot(holder, name, env, request=request)
    ask_code = previous is not None and state == "waiting for a code"
    if previous is not None and (not ask_code or profile.challenge is None):
        return False
    if collected is None:
        collected, _ = credentials.collect(
            name,
            tunnel,
            profile.challenge,
            env=env,
            defer=cancel.defer,
            ask_code=ask_code,
            no_input=no_input,
        )
    elif not ask_code:
        collected = dataclasses.replace(collected, code=None)
    with cancel.defer():
        if previous is not None:
            answer.stop_helper(holder, name, env, expected=previous)
        answer.start_helper(
            config, holder, name, collected, request, env, no_input=no_input
        )
    output.note(f"Password helper started for {name!r}.")
    return True


def client_start(
    config: Config,
    tunnel_name: str,
    holder_name: str,
    *,
    replace: bool,
    no_input: bool = False,
    env: Mapping[str, str] = os.environ,
) -> int:
    """Run the client side and return the exit status for the CLI to propagate."""
    if paths.test_enabled() and not paths.test_enabled(env):
        env = {**env, **paths.switch_env()}
    tunnel = config.tunnels.get(tunnel_name)
    is_openvpn = tunnel is not None and tunnel.kind == "openvpn"
    if (
        not is_openvpn
        and sys.platform.startswith("linux")
        and not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))
    ):
        raise _failure("no-display", "Run this command from a client with a desktop.")
    try:
        with _operation() as (cancel, cleanup):
            profile = None
            if is_openvpn:
                assert tunnel is not None and tunnel.config is not None
                profile = ovpn.read_profile(tunnel.config)
            payload = interface.request_payload(
                config,
                tunnel_name,
                holder_name,
                replace=replace,
                remotes=profile.remotes if profile is not None else None,
                asks_credentials=profile.credentials if profile is not None else True,
            )
            if profile is None:
                # A missing helper stops before any session or sudo prompt.
                helper = login.helper_command(
                    payload["tunnel"], env=env, resources=cleanup
                )
            interface.check_hello(config, holder_name, no_input=no_input, env=env)
            requested = time.monotonic()
            attach = payload["tunnel"].get("credentials") == "client"
            collected = None

            def request_start():
                reply = _request(
                    config, holder_name, tunnel_name, payload, env, no_input=no_input
                )
                if reply.get("running") is True and not replace:
                    if profile is None or not _resume_helper(
                        config,
                        holder_name,
                        tunnel_name,
                        tunnel,
                        profile,
                        payload["tunnel"]["remotes"],
                        env,
                        cancel,
                        collected,
                        no_input=no_input,
                    ):
                        _running_note(tunnel_name, holder_name, is_openvpn)
                    return None
                request_id = reply.get("request")
                if (
                    request_id is not None
                    and config.holders[holder_name].kind == "lima"
                ):
                    require_lima_tun(config, holder_name, env, no_input=no_input)
                return request_id

            request_id = request_start()
            if request_id is None:
                return 0
            data = b""
            if profile is not None:
                username = password = None
                if profile.credentials:
                    assert tunnel is not None
                    collected, password = credentials.collect(
                        tunnel_name,
                        tunnel,
                        profile.challenge,
                        env=env,
                        defer=cancel.defer,
                        no_input=no_input,
                    )
                    username = collected.username
                result = login.LoginResult(
                    "openvpn",
                    {
                        "profile": profile.text,
                        "username": username,
                        "password": password,
                    },
                )
                try:
                    data = login.canonical(result)
                except ActionFailed as failure:
                    raise ConfigError(failure.problems) from None
                if len(data) > _MAX_RESULT:
                    raise ConfigError(
                        Problem("openvpn-config", "OpenVPN login output exceeds 1 MiB.")
                    )
                # Leave time for the start session to claim the request on the holder.
                if profile.credentials and time.monotonic() - requested >= (
                    0.9 * paths.wait_limit(interface._WAIT, env)
                ):
                    request_id = request_start()
                    if request_id is None:
                        return 0
            if no_input and attach and config.holders[holder_name].kind != "local":
                previous, _ = answer.helper_snapshot(holder_name, tunnel_name, env)
                if previous is not None and previous[2] != request_id:
                    # A replacement helper needs this shared report to verify its start.
                    interface.session_args(
                        config,
                        holder_name,
                        "report",
                        read_only=True,
                        batch=True,
                        no_input=True,
                        env=env,
                    )
            with cancel.defer():
                start, diagnostics = cleanup.enter_context(
                    _terminal_session(
                        config, holder_name, "start", request_id, env, no_input=no_input
                    )
                )
            try:
                status, _ = interface.run_session(
                    config, holder_name, "ready", request_id, no_input=no_input, env=env
                )
            except ActionFailed as failure:
                if any(
                    p.code in {"holder-version", "no-input-confirm"}
                    for p in failure.problems
                ):
                    raise
                status = 1
            ready = status == 0
            login_failure = None
            if ready and start.poll() is None:
                if profile is None:
                    try:
                        data = _login_result(
                            payload["tunnel"], helper, start, cancel, cleanup
                        )
                    except ActionFailed as failure:
                        login_failure, data = failure, b""
                try:
                    if start.poll() is None:
                        _feed_session(
                            config,
                            holder_name,
                            request_id,
                            env,
                            data,
                            start,
                            cancel,
                            cleanup,
                            no_input=no_input,
                        )
                except ActionFailed:
                    if login_failure:
                        raise login_failure from None
                    raise
            status = start.wait() if ready else start.poll()
        if login_failure:
            raise login_failure
        if ready and status == 0:
            diagnostics.replay()
            if attach:
                with _operation() as (cancel, _), cancel.defer():
                    answer.start_helper(
                        config,
                        holder_name,
                        tunnel_name,
                        dataclasses.replace(collected, code=None),
                        request_id,
                        env,
                        no_input=no_input,
                    )
            return 0
        # Cancelling a start that never became ready can itself produce an interruption.
        if (failure := diagnostics.failure()) and (
            status is not None
            or any(p.message != _INTERRUPTED for p in failure.problems)
        ):
            raise failure
        if not status:
            raise _failure("not-ready", "The holder did not become ready for login.")
        return 128 - status if status < 0 else status
    except _Cancelled:
        raise _failure("interrupted", _INTERRUPTED) from None
    except OSError:
        raise _failure("login-handoff", "The client login handoff failed.") from None
