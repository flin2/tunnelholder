"""Relay one OpenVPN password question and answer it from the client."""

from __future__ import annotations

import fcntl
import json
import os
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, suppress
from pathlib import Path

from .. import output, paths, run
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import interface, records
from . import credentials, ovpn, ovpn_mgmt

_EXCHANGE_WAIT = 10
_REPORT_WAIT = 4
_STOP_WAIT = 5
_UNUSED = 4
_POLL = 0.05
_MAX_ANSWER = 4096
_QUESTION = {"question": "password"}
_TOKEN = "The server issued a session token."
_WAITING = "waiting for a code"
_STATES = ("connected", "retrying", _WAITING)
_TERM = (signal.SIGTERM,)
_NO_INPUT_ENV = "_TUNNELHOLDER_ANSWER_NO_INPUT"


class _Refused(Exception):
    """The recorded start no longer accepts client credentials."""


def _relay_record(name, request, env):
    record = records.read(name, env)
    if record is None or records.match(record, env).state != "running":
        raise _Refused(f"Tunnel {name!r} is not running on this holder.")
    if record["request"] != request:
        raise _Refused(
            f"Tunnel {name!r} was started again after this password helper began."
        )
    definition = record["definition"]
    if definition.get("kind") != "openvpn" or definition.get("credentials") != "client":
        raise _Refused(f"Tunnel {name!r} does not ask the client for its password.")
    return record["pid"], record["pid_start"]


def _relay_answer(line):
    fields = interface._object(line)
    if fields.keys() != {"username", "password"} or not all(
        isinstance(value, str) for value in fields.values()
    ):
        raise ValueError("Invalid credential answer.")
    username, password = fields["username"], fields["password"]
    ovpn.build_input("", username, password)
    return username, password


def _relay_exchange(sock, stdin, alive):
    management = bytearray()
    incoming = bytearray()
    deadline = None
    while deadline is None or time.monotonic() < deadline:
        remaining = None if deadline is None else max(0, deadline - time.monotonic())
        readable, _, _ = select.select([sock, stdin], [], [], remaining)
        if sock in readable:
            data = sock.recv(4096)
            if not data:
                return
            management.extend(data)
            while (newline := management.find(b"\n")) >= 0:
                line = (
                    management[:newline].rstrip(b"\r").decode("utf-8", errors="replace")
                )
                del management[: newline + 1]
                if ovpn_mgmt.token(line):
                    output.note(_TOKEN)
                if deadline is None and ovpn_mgmt.question(line):
                    deadline = time.monotonic() + _EXCHANGE_WAIT
                    output.out(json.dumps(_QUESTION))
            if len(management) > 65536:
                raise OSError("Oversized management line.")

        if stdin in readable:
            data = os.read(stdin, _MAX_ANSWER + 1 - len(incoming))
            if not data:
                return
            if deadline is None:
                raise ValueError("Unsolicited credential answer.")
            incoming.extend(data)
            if len(incoming) > _MAX_ANSWER:
                raise ValueError("Oversized credential answer.")
            if b"\n" not in incoming:
                continue
            line, _, trailing = incoming.partition(b"\n")
            if trailing:
                raise ValueError("Expected one credential answer.")
            username, password = _relay_answer(line)
            alive()
            if time.monotonic() >= deadline:
                break
            ovpn_mgmt.answer(
                sock, username, password, time.monotonic() + _EXCHANGE_WAIT
            )
            return
    # Only expiration before either command certifies that the answer was unused.
    raise SystemExit(_UNUSED)


def agent_credentials(ctx):
    """Stream only a fixed question and its validated answer."""
    name, request, env = ctx.args.name, ctx.args.request, ctx.env
    interface._check_name("tunnel", name)
    interface._check_id(request)
    if sys.stdin.isatty():
        raise interface._invalid("The credential relay requires a pipe.")
    path = paths.state_dir(env) / "tunnels" / f"{name}.sock"
    try:
        identity = _relay_record(name, request, env)

        def alive():
            if _relay_record(name, request, env) != identity:
                raise _Refused(f"Tunnel {name!r} is not running on this holder.")
            return True

        try:
            sock = ovpn_mgmt.connect(path, time.monotonic() + 1, alive)
        except OSError:
            output.note(f"Cannot reach OpenVPN's management socket for {name!r}.")
            raise SystemExit(1) from None
        with sock:
            _relay_exchange(sock, sys.stdin.fileno(), alive)
    except _Refused as refusal:
        output.note(str(refusal))
        raise SystemExit(3) from None
    except ovpn_mgmt.Rejected:
        # A refusal can end OpenVPN or lead to another question.
        return
    except (ActionFailed, ConfigError, EOFError, OSError, ValueError):
        raise SystemExit(1) from None


def _process_start(pid):
    if pid <= 1:
        return None
    try:
        if sys.platform.startswith("linux"):
            # The holder test proc tree never describes the client's helper.
            fd = records._open_process(Path("/proc") / str(pid))
            try:
                start, state = records._process_stat(fd)
            finally:
                os.close(fd)
            return None if state in (b"X", b"Z") else start
        if sys.platform == "darwin":
            result = subprocess.run(
                ["/bin/ps", "-o", "stat=", "-o", "lstart=", "-p", str(pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                timeout=2,
                check=False,
                text=True,
            )
            fields = result.stdout.split(maxsplit=1)
            if result.returncode == 0 and len(fields) == 2 and "Z" not in fields[0]:
                return fields[1].strip()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def _small_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="ascii") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            return None
        try:
            return stream.read(256).strip()
        except UnicodeError:
            return None


def _write(path, text):
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="ascii", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text + "\n")
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


class _HelperFiles:
    def __init__(self, holder, tunnel, env):
        interface._check_name("holder", holder)
        interface._check_name("tunnel", tunnel)
        directory = paths.runtime_dir(env) / "answer"
        self.directory = directory
        self.pid = directory / f"{holder}.{tunnel}.pid"
        self.state = directory / f"{holder}.{tunnel}.state"

    @contextmanager
    def locked(self):
        # Serialize publication, ownership checks and removal without a stale lock file.
        paths.private_dir(self.directory)
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def identity(self):
        saved = _small_file(self.pid)
        if saved:
            # macOS lstart contains spaces, so keep the entire final field.
            fields = saved.split(maxsplit=2)
            if (
                len(fields) == 3
                and fields[0].isdigit()
                and interface._ID.fullmatch(fields[1])
            ):
                return int(fields[0]), fields[2], fields[1]
        return None

    def live(self):
        identity = self.identity()
        if identity is not None and _process_start(identity[0]) == identity[1]:
            return identity
        return None

    def clear(self, identity):
        if self.identity() == identity:
            self.state.unlink(missing_ok=True)
            self.pid.unlink(missing_ok=True)


def helper_snapshot(holder, tunnel, env, *, request=None):
    """Read the identity and state together for a subsequent conditional stop."""
    files = _HelperFiles(holder, tunnel, env)
    if not files.directory.exists():
        return None, None
    try:
        with files.locked():
            identity = files.live()
            if request is not None and (identity is None or identity[2] != request):
                return None, None
            state = _small_file(files.state) if identity is not None else None
            return identity, state if state in _STATES else None
    except (ActionFailed, OSError):
        return None, None


def helper_state(holder, tunnel, env, *, request=None) -> str | None:
    return helper_snapshot(holder, tunnel, env, request=request)[1]


def stop_helper(holder, tunnel, env, *, expected=None):
    """Stop only the live password helper identified for this operation."""
    files = _HelperFiles(holder, tunnel, env)
    if not files.directory.exists():
        return
    with files.locked():
        identity = files.live()
        if identity is None or (expected is not None and identity != expected):
            return
        with suppress(ProcessLookupError):
            os.kill(identity[0], signal.SIGTERM)
    deadline = time.monotonic() + _STOP_WAIT
    while _process_start(identity[0]) == identity[1]:
        if time.monotonic() >= deadline:
            raise ActionFailed(
                Problem(
                    "password-helper", f"Could not stop password helper for {tunnel!r}."
                )
            )
        time.sleep(_POLL)


def _helper_input():
    if sys.stdin.isatty():
        raise interface._invalid("The password helper requires a pipe.")
    value = interface._object(sys.stdin.buffer.read(interface._MAX_JSON + 1))
    if value.keys() != {"username", "password", "request", "challenge", "code"}:
        raise interface._invalid("Invalid password helper input.")
    interface._check_id(value["request"])
    username, password = value["username"], value["password"]
    challenge, code = value["challenge"], value["code"]
    form = None
    if challenge is not None:
        if (
            not isinstance(challenge, dict)
            or challenge.keys() != {"text", "echo", "form"}
            or not isinstance(challenge["text"], str)
            or type(challenge["echo"]) is not bool
            or challenge["form"] not in ("scrv1", "concat")
        ):
            raise interface._invalid("Invalid password helper challenge.")
        form = challenge["form"]
    if (
        not isinstance(username, str)
        or (password is not None and not isinstance(password, str))
        or (code is not None and (form is None or not isinstance(code, str)))
    ):
        raise interface._invalid("Invalid password helper credentials.")
    return username, password, value["request"], form, code


def _open_log(holder, tunnel, env):
    directory = paths.private_dir(paths.state_dir(env) / "answer")
    fd = os.open(
        directory / f"{holder}.{tunnel}.log",
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
    )
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        os.close(fd)
        raise OSError("Unsafe password helper log.")
    return os.fdopen(fd, "w", encoding="ascii", buffering=1)


def start_helper(config, holder, tunnel, collected, request, env, *, no_input=False):
    """Send the startup object on a pipe to a detached copy of this CLI."""
    target = interface._holder(config, holder)
    interface._check_id(request)
    files = _HelperFiles(holder, tunnel, env)
    challenge = None
    if collected.challenge is not None:
        text, echo, form = collected.challenge
        challenge = {"text": text, "echo": echo, "form": form}
    data = json.dumps(
        {
            "username": collected.username,
            "password": collected.password,
            "request": request,
            "challenge": challenge,
            "code": collected.code,
        }
    ).encode("utf-8")
    command = [
        *interface._local_command(),
        "agent",
        "answer",
        tunnel,
        "--holder",
        holder,
    ]
    child_env = dict(env)
    child_env.pop(_NO_INPUT_ENV, None)
    if no_input:
        child_env[_NO_INPUT_ENV] = "1"
    try:
        child = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=child_env,
            start_new_session=True,
        )
        try:
            with child.stdin:
                child.stdin.write(data)
            deadline = time.monotonic() + 5
            may_replace = no_input and target.kind != "local"
            while child.poll() is None:
                identity = files.live()
                if identity is not None:
                    if identity[0] == child.pid and identity[2] == request:
                        return
                    if may_replace and identity[2] != request:
                        # Allow one replacement, including both 5s SSH config queries.
                        deadline += 2 * 5 + _REPORT_WAIT + _STOP_WAIT
                        may_replace = False
                if time.monotonic() >= deadline:
                    raise TimeoutError
                time.sleep(_POLL)
            if child.returncode == 0:
                return
            raise OSError("Password helper failed to start.")
        except BaseException:
            with suppress(ProcessLookupError):
                child.terminate()
            child.wait()
            raise
    except OSError:
        raise ActionFailed(
            Problem(
                "password-helper", f"Could not start password helper for {tunnel!r}."
            )
        ) from None


def _events(child, log, on_quiet):
    """Read the two session streams, logging only the relay's fixed token notice."""
    streams = {child.stdout.fileno(): bytearray(), child.stderr.fileno(): bytearray()}
    deadline = time.monotonic() + _EXCHANGE_WAIT if on_quiet else None
    while streams:
        timeout = None
        if deadline is not None:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                on_quiet()
                deadline = timeout = None
        readable, _, _ = select.select(list(streams), [], [], timeout)
        for fd in readable:
            data = os.read(fd, 4096)
            if not data:
                del streams[fd]
                continue
            buffer = streams[fd]
            buffer.extend(data)
            while (newline := buffer.find(b"\n")) >= 0:
                line = bytes(buffer[:newline])
                del buffer[: newline + 1]
                if fd == child.stderr.fileno():
                    if line == _TOKEN.encode():
                        print(_TOKEN, file=log)
                elif len(line) <= _MAX_ANSWER:
                    try:
                        value = interface._object(line)
                    except ConfigError:
                        continue
                    if value == _QUESTION:
                        deadline = None
                        yield
            if len(buffer) > _MAX_ANSWER:
                # Preserve that this is an oversized line until its newline arrives.
                buffer[:] = b" " * (_MAX_ANSWER + 1)


class _Answers:
    """Keep an in-flight password command across the relay's question deadline."""

    def __init__(self, name, command, env, username, password, form, code):
        self.name, self.command, self.env = name, command, env
        self.username, self.password, self.form, self.code = (
            username,
            password,
            form,
            code,
        )
        self.pending = None
        self.process = None
        self.waiting = False

    def prepare(self, relay, deadline, cancel):
        if self.pending is None:
            password = self.password
            if self.command is not None:
                if self.process is None:
                    with cancel.defer():
                        self.process = subprocess.Popen(
                            self.command,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            process_group=0,
                            env=self.env,
                        )
                while relay.poll() is None and time.monotonic() < deadline:
                    try:
                        raw, _ = self.process.communicate(timeout=_POLL)
                    except subprocess.TimeoutExpired:
                        continue
                    status = self.process.returncode
                    self.process = None
                    password = credentials.password_output(self.name, status, raw)
                    break
                else:
                    return None
            if self.form is not None:
                password = ovpn.compose_password(password, self.code, self.form)
            ovpn.build_input("", self.username, password)
            self.pending = (
                json.dumps({"username": self.username, "password": password}).encode(
                    "utf-8"
                )
                + b"\n"
            )
        return self.pending

    def sent(self):
        self.pending = self.code = None

    def close(self):
        if self.process is not None:
            credentials._end_command(self.process)
            self.process.stdout.close()
            self.process.wait()
            self.process = None


def _one_relay(ctx, holder, name, request, answers, cancel, set_state, log):
    argv = interface.session_args(
        ctx.config,
        holder,
        "credentials",
        name,
        request=request,
        batch=True,
        read_only=True,
        env=ctx.env,
    )
    executable = run.find_program("ssh", env=ctx.env) if argv[0] == "ssh" else None
    if argv[0] == "ssh" and executable is None:
        raise OSError("SSH is unavailable.")

    def quiet():
        # A different client may have answered while this relay was queued.
        if answers.waiting:
            answers.waiting = False
            set_state("connected")
        if answers.command is not None:
            answers.close()
            answers.pending = None

    child = status = None
    submitted = False
    try:
        with cancel.defer():
            child = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                executable=executable,
                env=ctx.env,
                process_group=0,
            )
        set_state(_WAITING if answers.waiting else "connected")
        carried = (
            answers.waiting
            or answers.process is not None
            or answers.pending is not None
        )
        events = _events(child, log, quiet if carried else None)
        for _ in events:
            print("OpenVPN asked for a password.", file=log)
            if answers.form is not None and answers.code is None:
                answers.waiting = True
                set_state(_WAITING)
            else:
                deadline = time.monotonic() + _EXCHANGE_WAIT
                data = answers.prepare(child, deadline, cancel)
                if (
                    data is not None
                    and child.poll() is None
                    and not select.select([child.stdout], [], [], 0)[0]
                    and time.monotonic() < deadline
                ):
                    submitted = True
                    try:
                        while data:
                            data = data[os.write(child.stdin.fileno(), data) :]
                    except BrokenPipeError:
                        pass
            break
        for _ in events:
            pass
        status = child.wait()
        return status
    finally:
        if submitted and status != _UNUSED:
            answers.sent()
        if child is not None:
            with cancel.defer():
                credentials._end_command(child)
                with child:
                    pass


def _serve(ctx, holder, name, request, answers, cancel, set_state, log):
    delays = (5, 10, 20, 40, 60)
    failures = 0
    while True:
        try:
            status = _one_relay(
                ctx, holder, name, request, answers, cancel, set_state, log
            )
        except (ActionFailed, ConfigError, OSError, ValueError):
            status = 1
        if status == 3:
            return
        if status in (0, _UNUSED):
            failures = 0
            continue
        set_state("retrying")
        time.sleep(delays[min(failures, len(delays) - 1)])
        failures += 1


def agent_answer(ctx):
    """Run the detached client helper for a single recorded OpenVPN start."""
    from . import handoff

    no_input = os.environ.pop(_NO_INPUT_ENV, None) == "1"
    name, holder, env = ctx.args.name, ctx.args.holder, ctx.env
    files = _HelperFiles(holder, name, env)
    interface._holder(ctx.config, holder)
    tunnel = ctx.config.tunnels.get(name)
    if tunnel is None or tunnel.kind != "openvpn":
        raise interface._invalid("The password helper requires an OpenVPN tunnel.")
    username, password, request, form, code = _helper_input()
    if (password is None) != (tunnel.password_command is not None):
        raise interface._invalid("Invalid password helper password source.")
    pid = os.getpid()
    start = _process_start(pid)
    if start is None:
        raise ActionFailed(
            Problem("password-helper", "Could not identify password helper.")
        )
    identity = (pid, start, request)
    cancel = handoff._Cancellation()
    answers = _Answers(
        name, tunnel.password_command, env, username, password, form, code
    )

    def set_state(state):
        with cancel.defer(), files.locked():
            if files.identity() != identity:
                raise handoff._Cancelled
            _write(files.state, state)

    registered = False
    with handoff._signals(cancel, _TERM):
        try:
            with _open_log(holder, name, env) as log:
                while True:
                    with cancel.defer(), files.locked():
                        previous = files.live()
                        if previous is None:
                            _write(files.state, "connected")
                            _write(files.pid, f"{pid} {request} {start}")
                            registered = True
                            break
                        if previous[2] == request:
                            return
                    # Check the holder outside the lock, then stop only that incumbent.
                    record = handoff._helper_record(
                        ctx.config,
                        holder,
                        name,
                        env,
                        batch=True,
                        no_input=no_input,
                        timeout=_REPORT_WAIT,
                    )
                    if record is None:
                        raise ActionFailed(
                            Problem(
                                "password-helper",
                                "Could not verify the current tunnel start.",
                            )
                        )
                    if record["request"] != request:
                        return
                    stop_helper(holder, name, env, expected=previous)
                _serve(ctx, holder, name, request, answers, cancel, set_state, log)
        except handoff._Cancelled:
            pass
        finally:
            with handoff._signals(signal.SIG_IGN, _TERM):
                answers.close()
                if registered:
                    with files.locked():
                        files.clear(identity)
