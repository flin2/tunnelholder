import errno
import os
import pty
import re
import secrets
import select
import shlex
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import pytest

from tunnelholder import paths


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--live", action="store_true", help="Run tests using real services."
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    has_limactl = shutil.which("limactl") is not None
    run_live = config.getoption("--live")
    netns_items = [item for item in items if item.get_closest_marker("netns")]
    if netns_items:
        reason = _netns_skip_reason()
        if reason:
            for item in netns_items:
                item.add_marker(pytest.mark.skip(reason=reason))

    openvpn_items = [item for item in items if item.get_closest_marker("openvpn")]
    if openvpn_items:
        reason = _openvpn_skip_reason()
        if reason:
            for item in openvpn_items:
                item.add_marker(pytest.mark.skip(reason=reason))

    for item in items:
        if not has_limactl and item.get_closest_marker("lima") is not None:
            item.add_marker(pytest.mark.skip(reason="limactl is not on PATH"))
        if not run_live and item.get_closest_marker("live") is not None:
            item.add_marker(pytest.mark.skip(reason="pass --live to run live tests"))


def _netns_skip_reason():
    if sys.platform != "linux":
        return "namespace mode needs Linux"

    from tunnelholder.tunnel.netns import capability

    env = {
        key: value for key, value in os.environ.items() if key != "TUNNELHOLDER_TEST"
    }
    result = capability(env)
    if not result["available"]:
        return (
            f"namespace capability test failed: {result['reason']} ({result['detail']})"
        )
    return None


def _openvpn_skip_reason():
    program = os.environ.get("TUNNELHOLDER_TEST_OPENVPN")
    if not program:
        return "set TUNNELHOLDER_TEST_OPENVPN to run real OpenVPN tests"
    try:
        result = subprocess.run(
            [program, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        version = re.match(r"OpenVPN (\d+)\.(\d+)", result.stdout)
        supported = version and tuple(map(int, version.groups())) >= (2, 6)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        supported = False
    if not supported:
        return "TUNNELHOLDER_TEST_OPENVPN is not OpenVPN 2.6 or newer"
    if shutil.which("openssl") is None:
        return "openssl is not on PATH"
    if shutil.which("ip", path="/usr/sbin:/sbin") is None:
        return "ip is not in /usr/sbin or /sbin"
    return None


@contextmanager
def _test_home():
    base = Path(
        os.environ.get("TUNNELHOLDER_TEST_BASE") or tempfile.gettempdir()
    ).absolute()
    alphabet = string.ascii_lowercase + string.digits
    while True:
        home = base / "".join(secrets.choice(alphabet) for _ in range(6))
        socket = home / ".ssh/tunnelholder/cm" / ("0" * 12)
        if paths.control_socket_bytes(socket) > paths.SOCKET_PATH_MAX:
            pytest.fail(
                "TUNNELHOLDER_TEST_BASE is too long for the "
                f"{paths.SOCKET_PATH_MAX}-byte SSH socket limit at {socket}."
            )
        try:
            home.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue

    try:
        yield home
    finally:
        shutil.rmtree(home)


@pytest.fixture
def th_env():
    from standins.driver import State, install

    real_ssh = shutil.which("ssh")
    if real_ssh is None:
        pytest.fail(
            "The stand-ins require a real ssh on PATH for configuration evaluation."
        )
    with ExitStack() as cleanup:
        home = cleanup.enter_context(_test_home())
        (home / ".tunnelholder-test-home").touch()
        (home / "run").mkdir(mode=0o700)
        (home / "tmp").mkdir()
        state = State(home)
        state.initialize(os.path.abspath(real_ssh))
        cleanup.callback(state.finish_openvpn_workers)
        install(home)
        env = {
            "HOME": str(home),
            "PATH": f"{home / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
            "TMPDIR": str(home / "tmp"),
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "XDG_CACHE_HOME": str(home / ".cache"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CONFIG_DIRS": str(home / ".config-shared"),
            "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_DATA_DIRS": str(home / ".local/share-shared"),
            "XDG_STATE_HOME": str(home / ".local/state"),
            "XDG_RUNTIME_DIR": str(home / "run"),
            "TUNNELHOLDER_TEST": "1",
            "TUNNELHOLDER_TEST_WAIT": "2",
        }
        cleanup.callback(_finish_password_helpers, env)
        yield env, home


def _finish_password_helpers(env):
    from tunnelholder.tunnel import answer

    for path in (paths.runtime_dir(env) / "answer").glob("*.pid"):
        holder, tunnel = path.stem.split(".")
        identity, _ = answer.helper_snapshot(holder, tunnel, env)
        if identity is not None:
            try:
                os.kill(identity[0], signal.SIGCONT)
            except ProcessLookupError:
                pass
            answer.stop_helper(holder, tunnel, env, expected=identity)


def _run_in_pty(argv, env, input, timeout):
    """Attach all streams to a terminal and return its combined output in stdout."""
    master, slave = pty.openpty()
    try:
        try:
            settings = termios.tcgetattr(slave)
            settings[3] &= ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, settings)
            process = subprocess.Popen(
                argv,
                env=env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        finally:
            os.close(slave)
        with process:
            pending = (input or "").encode() + b"\x04\x04"
            output = bytearray()
            deadline = time.monotonic() + timeout
            os.set_blocking(master, False)
            try:
                while True:
                    ready, writable, _ = select.select(
                        [master],
                        [master] if pending else [],
                        [],
                        max(0, deadline - time.monotonic()),
                    )
                    if not ready and not writable:
                        raise subprocess.TimeoutExpired(
                            argv, timeout, output=bytes(output)
                        )
                    if ready:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError as error:
                            if error.errno != errno.EIO:
                                raise
                            break
                        if not chunk:
                            break
                        output.extend(chunk)
                    if writable:
                        try:
                            pending = pending[os.write(master, pending) :]
                        except OSError as error:
                            if error.errno != errno.EIO:
                                raise
                            pending = b""
                process.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                if process.poll() is None:
                    process.kill()
            text = output.decode(errors="replace").replace("\r\n", "\n")
            return subprocess.CompletedProcess(argv, process.returncode, text, "")
    finally:
        os.close(master)


@pytest.fixture
def run_th(th_env):
    env, _ = th_env

    def invoke(*args, input=None, tty=False):
        argv = [sys.executable, "-m", "tunnelholder", *args]
        if tty:
            return _run_in_pty(argv, env, input, timeout=15)
        return subprocess.run(
            argv,
            env=env,
            input=input,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    return invoke


def _exec_controlling(argv, env, role):
    try:
        terminal = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        try:
            assert os.tcgetpgrp(terminal) == os.getpgrp()
            assert (os.getsid(0) == os.getpid()) == (role == "leader")
        finally:
            os.close(terminal)
        os.execve(argv[0], argv, env)
    except (AssertionError, OSError) as error:
        os.write(2, f"Controlling-terminal harness failed: {error}\n".encode())
        os._exit(125)


def _terminal_job(argv, env, report_pid):
    read_gate, write_gate = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(report_pid)
        os.close(write_gate)
        os.setpgid(0, 0)
        if os.read(read_gate, 1) != b"1":
            os._exit(125)
        os.close(read_gate)
        _exec_controlling(argv, env, "foreground")
    os.close(read_gate)
    os.write(report_pid, str(pid).encode())
    os.close(report_pid)
    os.setpgid(pid, pid)
    os.tcsetpgrp(0, pid)
    os.write(write_gate, b"1")
    os.close(write_gate)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    os._exit(code if code >= 0 else 128 - code)


def _run_controlling(argv, env, role, timeout):
    read_pid, write_pid = os.pipe()
    leader, terminal = pty.fork()
    if leader == 0:
        os.close(read_pid)
        if role == "leader":
            os.close(write_pid)
            _exec_controlling(argv, env, role)
        try:
            _terminal_job(argv, env, write_pid)
        except OSError as error:
            os.write(2, f"Controlling-terminal job setup failed: {error}\n".encode())
            os._exit(125)
    os.close(write_pid)
    deadline = time.monotonic() + timeout
    output = bytearray()
    finished = False
    try:
        while True:
            if not select.select(
                [terminal], [], [], max(0, deadline - time.monotonic())
            )[0]:
                raise subprocess.TimeoutExpired(argv, timeout, output=bytes(output))
            try:
                chunk = os.read(terminal, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output.extend(chunk)
        while True:
            waited, status = os.waitpid(leader, os.WNOHANG)
            if waited:
                finished = True
                return subprocess.CompletedProcess(
                    argv,
                    os.waitstatus_to_exitcode(status),
                    output.decode(errors="replace").replace("\r\n", "\n"),
                    "",
                )
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(argv, timeout, output=bytes(output))
            time.sleep(0.01)
    finally:
        if not finished:
            os.set_blocking(read_pid, False)
            if select.select([read_pid], [], [], 0)[0] and (
                job := os.read(read_pid, 64)
            ):
                try:
                    os.killpg(int(job), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                os.killpg(leader, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(leader, 0)
        os.close(read_pid)
        os.close(terminal)


@pytest.fixture
def run_th_controlling(th_env):
    env, _ = th_env

    def invoke(*args, role="foreground"):
        argv = [sys.executable, "-m", "tunnelholder", *args]
        return _run_controlling(argv, env, role, timeout=15)

    return invoke


@pytest.fixture
def state(th_env):
    from standins.driver import State

    _, home = th_env
    return State(home)


@pytest.fixture
def calls(state):
    return state.calls


@pytest.fixture
def loopback_holder(state):
    from standins.driver import install

    def create(alias="office", *, installed=True, short_state=False):
        if not installed and Path("/usr/local/bin/tunnelholder").exists():
            pytest.skip("/usr/local/bin/tunnelholder exists on the test machine")
        if short_state:
            home = state.root / "h" / alias
        else:
            home = state.root / "hosts" / alias / "home"
        home.mkdir(parents=True, mode=0o700)
        (home / ".tunnelholder-test-home").touch()
        (home / "run").mkdir(mode=0o700)
        (home / "tmp").mkdir()
        (home / "proc").mkdir()
        install(home, state.root)
        if short_state:
            (home / ".short-state").touch()
        if installed:
            path = home / ".local/bin/tunnelholder"
            path.parent.mkdir(parents=True)
            path.write_text(
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m tunnelholder "$@"\n',
                encoding="utf-8",
            )
            path.chmod(0o700)

        def register(data):
            data["hosts"].setdefault(alias, {})
            data["loopback_holders"].append(alias)

        state.update(register)
        return home

    return create
