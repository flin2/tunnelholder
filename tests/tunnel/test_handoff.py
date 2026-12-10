import errno
import hashlib
import io
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from standins.driver import State

from tunnelholder import paths
from tunnelholder.cli import main
from tunnelholder.config.load import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import handoff, login

_CLIENT = """
import sys
from tunnelholder.cli import main
raise SystemExit(main(["tunnel", "up", "campus", "--on", sys.argv[1], "--replace"]))
"""
# Put before _CLIENT to record each session's process ID in the client's home.
_SESSION_PIDS = """
import pathlib
from tunnelholder.tunnel import handoff
session = handoff._session
def recorded(config, holder, verb, *args, **kwargs):
    child = session(config, holder, verb, *args, **kwargs)
    pathlib.Path.home().joinpath(f"{verb}.pid").write_text(str(child.pid))
    return child
handoff._session = recorded
"""
_HELPER = "openconnect-sso"
_RESULT = "HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc"


@pytest.fixture(params=["lab", "office"])
def setup(request, th_env, loopback_holder):
    env, home = th_env
    holder = request.param
    remote = loopback_holder("vm") if holder == "office" else home
    env.update(
        DISPLAY=":99",
        TUNNELHOLDER_TEST_START="start-tunnel",
        TUNNELHOLDER_TEST_WAIT="5",
    )
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    config.write_text(
        """
default_holder = "lab"

[holder.lab]
kind = "local"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["192.0.2.8"]
""",
        encoding="utf-8",
    )
    remote_env = {
        **env,
        "HOME": str(remote),
        "XDG_RUNTIME_DIR": str(remote / "run"),
        "XDG_STATE_HOME": str(remote / ".local/state"),
    }
    return load_config(config, env=env), holder, remote, remote_env


def _reply(state, program, **reply):
    state.update(lambda data: data["replies"].update({program: reply}))


def _start_stub(remote, digest):
    stub = remote / "bin/start-tunnel"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import hashlib, os, pathlib, sys\n"
        "data = sys.stdin.buffer.read()\n"
        "cookie = data.split(b'COOKIE=', 1)[-1].splitlines()[0]\n"
        f"assert hashlib.sha256(data).hexdigest() == {digest!r}\n"
        "assert sys.argv[1:] == ['campus']\n"
        "assert all(cookie not in os.fsencode(value) for value in sys.argv)\n"
        "assert all(cookie not in value for value in os.environb.values())\n"
        "pathlib.Path.home().joinpath('start-verdict').write_text('matched')\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)


def _invoke(setup, env, *, replace=True):
    config, holder, _, _ = setup
    return handoff.client_start(config, "campus", holder, replace=replace, env=env)


def _wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(0.02)
    pytest.fail("Timed out waiting for the test condition.")


@contextmanager
def _process(argv, env):
    with subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()


def _request_id(remote_env):
    directory = paths.runtime_dir(remote_env) / "requests"
    return next((file.stem for file in directory.glob("*.json")), None)


def _assert_clean(remote_env):
    directory = paths.runtime_dir(remote_env)
    assert not list(directory.glob("campus.*"))
    assert _request_id(remote_env) is None


def _old_tunnel(state, remote, remote_env):
    remote_state = State(state.root, remote)
    executable = remote / "bin/openconnect"
    directory = paths.state_dir(remote_env) / "tunnels"
    pid_file = directory / "campus.pid"
    args = [str(executable), "--interface", "th-campus", "--pid-file", str(pid_file)]
    pid = int(remote_state.update(lambda data: remote_state.start_process(data, args)))
    record = records.make_record(
        {"name": "campus", "kind": "anyconnect", "server": "vpn.example.edu"},
        pid=pid,
        executable=executable,
        interface="th-campus",
        pid_file=pid_file,
        log=directory / "campus.log",
        user="alice",
        client="lab",
        env=remote_env,
    )
    record_file = records.write(record, remote_env)
    return record, record_file.read_bytes(), record_file


def _assert_preserved(old_tunnel, state, remote_env, before):
    record, raw, record_file = old_tunnel
    assert record_file.read_bytes() == raw
    assert records.match(record, remote_env).state == "running"
    assert state.load()["processes"] == before


@pytest.mark.parametrize("success", [True, False])
def test_result_and_helper_stderr_are_private(
    setup, th_env, state, calls, capfd, monkeypatch, success
):
    env, home = th_env
    _, holder, remote, remote_env = setup
    marker = f"marker-{secrets.token_hex(24)}"
    canonical = f"HOST=vpn.example.edu\nCOOKIE={marker}\nFINGERPRINT=pin-sha256:abc"
    _start_stub(remote, hashlib.sha256(canonical.encode()).hexdigest())
    _reply(state, _HELPER, code=0 if success else 1)
    helper_command = login.helper_command

    def helper_stand_in(*args, **kwargs):
        argv, child_env = helper_command(*args, **kwargs)
        child_env["TUNNELHOLDER_TEST_HELPER_OUTPUT"] = canonical + "\nskip this line\n"
        child_env["TUNNELHOLDER_TEST_HELPER_ERROR"] = f"diagnostic: {marker}\n"
        return argv, child_env

    monkeypatch.setattr(login, "helper_command", helper_stand_in)
    if success:
        assert _invoke(setup, env) == 0
    else:
        with pytest.raises(
            ActionFailed, match="The login helper failed or the login window was closed"
        ):
            _invoke(setup, env)
    captured = capfd.readouterr()
    assert marker not in captured.out + captured.err
    assert marker not in json.dumps(calls())
    verdict = remote / "start-verdict"
    if success:
        assert verdict.read_text() == "matched"
        assert "Skipped 1 line(s) in the login result.\r\n" in captured.err
    else:
        assert not verdict.exists()
        assert "error:" not in captured.out + captured.err
    for entry in home.rglob("*"):
        if not entry.is_symlink() and entry.is_file():
            assert marker.encode() not in entry.read_bytes()
    log = calls()
    sudo = log.index({"program": "sudo", "args": ["-v"], "home": str(remote)})
    helper = next(i for i, call in enumerate(log) if call["program"] == _HELPER)
    assert sudo < helper
    if success:
        assert (
            log.index({"program": "sudo", "args": ["-n", "-v"], "home": str(remote)})
            > helper
        )
    _assert_clean(remote_env)
    assert (any(call["program"] == "ssh" for call in log)) == (holder == "office")


@pytest.mark.parametrize("code", [0, 1])
def test_pending_sudo_gates_readiness(setup, th_env, state, calls, code):
    config, holder, remote, remote_env = setup
    env, home = th_env
    _reply(state, "sudo -v", wait_for="sudo-gate", code=code)
    _reply(state, _HELPER, wait_for="helper-gate", code=1)
    argv = [sys.executable, "-c", _CLIENT, holder]
    with _process(argv, env) as client:
        _wait_for(lambda: any(c["program"] == "sudo" for c in calls()))
        assert not list(paths.runtime_dir(remote_env).glob("campus.*"))
        request_id = _request_id(remote_env)
        assert request_id is not None
        ready = interface.session_args(config, holder, "ready", request_id, env=env)
        with _process(ready, env) as readiness:
            assert not any(c["program"] == _HELPER for c in calls())
            assert readiness.poll() is None
            (home / "sudo-gate").touch()
            reply = json.loads(readiness.communicate(timeout=8)[0])
            assert reply["ready"] is (code == 0)
            assert readiness.returncode == code
        if code == 0:
            fifo = paths.runtime_dir(remote_env) / f"campus.{request_id}"
            assert stat.S_ISFIFO(fifo.lstat().st_mode)
            assert stat.S_IMODE(fifo.lstat().st_mode) == 0o600
            assert stat.S_IMODE(fifo.parent.lstat().st_mode) == 0o700
            (home / "helper-gate").touch()
        _, stderr = client.communicate(timeout=8)
    assert client.returncode == 1
    assert not (remote / "start-verdict").exists()
    assert any(c["program"] == _HELPER for c in calls()) == (code == 0)
    if code:
        assert b"Nothing was changed" in stderr
    _assert_clean(remote_env)


@pytest.mark.parametrize(
    "scenario", ["sudo", "closed", "timeout", "interrupt", "ignore", "unready"]
)
def test_unsuccessful_login_preserves_running_tunnel(
    setup, th_env, state, calls, scenario
):
    _, holder, remote, remote_env = setup
    env, home = th_env
    env["TUNNELHOLDER_TEST_WAIT"] = "1.5"
    old_tunnel = _old_tunnel(state, remote, remote_env)
    before = state.load()["processes"]
    _start_stub(remote, "")
    helper_pid = home / "helper.pid"
    if scenario == "unready":
        _reply(state, "sudo -v", wait_for="never")
    elif scenario == "sudo":
        _reply(state, "sudo -v", code=1)
    else:
        settings = {} if scenario == "closed" else {"wait_for": "never"}
        _reply(
            state,
            _HELPER,
            **settings,
            code=1,
            pid_file=helper_pid.name,
            ignore_term=scenario == "ignore",
        )

    argv = [sys.executable, "-c", _SESSION_PIDS + _CLIENT, holder]
    with _process(argv, env) as client:
        if scenario in {"interrupt", "ignore"}:
            _wait_for(helper_pid.is_file)
            os.kill(int((home / "start.pid").read_text()), signal.SIGINT)
            if holder == "lab":
                client.send_signal(signal.SIGINT)
        stdout, stderr = client.communicate(timeout=10)

    assert client.returncode == 1, stderr
    expected = {
        "sudo": "Sudo failed. Nothing was changed.",
        "closed": "The login helper failed or the login window was closed.",
        "timeout": "Timed out waiting for the login result.",
        "interrupt": "Tunnel start interrupted.",
        "ignore": "Tunnel start interrupted.",
        "unready": "The holder did not become ready for login.",
    }[scenario]
    assert (stdout + stderr).splitlines() == [f"error: {expected}".encode()]
    assert not (remote / "start-verdict").exists()
    if scenario in {"sudo", "unready"}:
        assert not any(c["program"] == _HELPER for c in calls())
    else:
        assert helper_pid.is_file()
        with pytest.raises(ProcessLookupError):
            os.kill(int(helper_pid.read_text()), 0)
    _assert_clean(remote_env)
    _assert_preserved(old_tunnel, state, remote_env, before)


def test_stop_helper_accepts_a_group_of_zombies(th_env, state, calls, monkeypatch):
    # macOS's killpg fails with EPERM, not ESRCH, while the group holds only
    # zombies: here, after the helper dies of SIGTERM and before it is reaped.
    env, home = th_env
    _reply(state, _HELPER, wait_for="never", code=1)
    helper = subprocess.Popen(
        [home / "bin" / _HELPER],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    _wait_for(lambda: any(c["program"] == _HELPER for c in calls()))
    killpg = os.killpg
    exited = False

    def macos_killpg(pgid, sig):
        nonlocal exited
        if exited:
            raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))
        killpg(pgid, sig)
        if sig == signal.SIGTERM:
            helper.stdout.read()  # EOF: the helper has exited, and nothing reaped it.
            exited = True

    monkeypatch.setattr(os, "killpg", macos_killpg)
    with helper:
        handoff._stop_helper(helper)
    assert helper.returncode == -signal.SIGTERM


class _Reads:
    """Return one chunk per read, as a pipe does when its writer pauses."""

    def __init__(self, chunks):
        self.chunks = iter(chunks)

    def read1(self, size):
        return next(self.chunks, b"")

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        pass


_INTERRUPTED_LINE = b"error: Tunnel start interrupted.\r\n"


@pytest.mark.parametrize(
    ("chunks", "shown", "messages"),
    [
        # A remote terminal echoes keys typed during the login wait.
        ([b"^C", _INTERRUPTED_LINE], b"^C", ["Tunnel start interrupted."]),
        ([b"^C", b"^C", _INTERRUPTED_LINE], b"^C^C", ["Tunnel start interrupted."]),
        ([b"q", b"^C", _INTERRUPTED_LINE], b"q^C", ["Tunnel start interrupted."]),
        (
            [b"[sudo] password for alice: ", b"\r\n", b"error: Sudo failed.\r\n"],
            b"[sudo] password for alice: \r\n",
            ["Sudo failed."],
        ),
        # Another program's error within a line is output.
        ([b"backend error: invalid key\r\n"], b"backend error: invalid key\r\n", []),
    ],
)
def test_relay_saves_the_holder_error_after_echo(chunks, shown, messages):
    for reads in (chunks, [b"".join(chunks)]):
        destination = SimpleNamespace(buffer=io.BytesIO())
        diagnostics = handoff._TerminalDiagnostics()
        handoff._relay_terminal(_Reads(reads), destination, diagnostics.stdout)
        assert destination.buffer.getvalue() == shown
        problems = failure.problems if (failure := diagnostics.failure()) else []
        assert [problem.message for problem in problems] == messages


@pytest.mark.parametrize("mode", ["symlink", "755"])
def test_refuses_unsafe_runtime_directory(setup, th_env, calls, mode):
    env, _ = th_env
    _, _, remote, remote_env = setup
    directory = paths.runtime_dir(remote_env)
    if mode == "symlink":
        target = remote / "target"
        target.mkdir(mode=0o700)
        directory.symlink_to(target, target_is_directory=True)
    else:
        directory.mkdir(mode=0o755)
    with pytest.raises(ActionFailed):
        _invoke(setup, env)
    assert not any(c["program"] in ("sudo", _HELPER) for c in calls())
    assert not list(directory.iterdir())


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux display check")
def test_no_display_stops_before_sessions(setup, th_env, calls):
    env, _ = th_env
    env.pop("DISPLAY")
    with pytest.raises(ActionFailed, match="client with a desktop"):
        _invoke(setup, env)
    assert not calls()


def test_no_replace_stops_before_login(setup, th_env, calls, monkeypatch, capfd):
    env, _ = th_env
    run_session = interface.run_session

    def running_reply(config, holder, verb, *args, **kwargs):
        if verb == "request":
            return 0, {"interface": 1, "running": True, "request": "a" * 24}
        return run_session(config, holder, verb, *args, **kwargs)

    monkeypatch.setattr(interface, "run_session", running_reply)
    assert _invoke(setup, env, replace=False) == 0
    assert "--replace" in capfd.readouterr().err
    assert not any(c["program"] in ("sudo", _HELPER) for c in calls())


@pytest.mark.parametrize("renew_status", [0, 1])
def test_start_requires_sudo_renewal_and_protects_the_valid_result(
    setup, th_env, state, calls, renew_status
):
    config, holder, remote, remote_env = setup
    env, home = th_env
    result = b"HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc"
    _start_stub(remote, hashlib.sha256(result).hexdigest())
    _reply(state, "sudo -n -v", wait_for="renew-gate", code=renew_status)
    payload = interface.request_payload(config, "campus", holder, replace=True)
    code, reply = interface.run_session(
        config, holder, "request", payload=payload, env=env
    )
    assert code == 0
    request_id = reply["request"]
    argv = interface.session_args(config, holder, "start", request_id, env=env)
    with _process(argv, env) as start:
        code, reply = interface.run_session(
            config, holder, "ready", request_id, env=env
        )
        assert code == 0 and reply["ready"] is True
        argv = interface.session_args(config, holder, "feed", request_id, env=env)
        fed = subprocess.run(
            argv, input=result, capture_output=True, env=env, timeout=8, check=False
        )
        assert fed.returncode == 0
        _wait_for(lambda: any(c["args"] == ["-n", "-v"] for c in calls()))
        start.send_signal(signal.SIGINT)
        start.send_signal(signal.SIGHUP)
        (home / "renew-gate").touch()
        _, stderr = start.communicate(timeout=8)
    assert start.returncode == renew_status, stderr
    assert (remote / "start-verdict").exists() == (renew_status == 0)
    _assert_clean(remote_env)


def test_feed_refuses_a_regular_file(setup, th_env):
    config, holder, _, remote_env = setup
    env, _ = th_env
    payload = interface.request_payload(config, "campus", holder, replace=True)
    code, reply = interface.run_session(
        config, holder, "request", payload=payload, env=env
    )
    assert code == 0
    request_id = reply["request"]
    fake_fifo = paths.runtime_dir(remote_env) / f"campus.{request_id}"
    fake_fifo.touch(mode=0o600)
    argv = interface.session_args(config, holder, "feed", request_id, env=env)
    fed = subprocess.run(
        argv,
        input=b"COOKIE=fixture\n",
        capture_output=True,
        env=env,
        timeout=8,
        check=False,
    )
    assert fed.returncode == 1
    assert fake_fifo.read_bytes() == b""


def _reaped(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


@pytest.mark.parametrize("setup", ["lab"], indirect=True)
@pytest.mark.parametrize("hook_status", [0, 1])
def test_interrupt_after_delivery_returns_the_start_status(
    setup, th_env, state, calls, hook_status
):
    _, holder, remote, remote_env = setup
    env, home = th_env
    digest = hashlib.sha256(_RESULT.encode()).hexdigest()
    _start_stub(remote, digest if hook_status == 0 else "")
    _reply(state, _HELPER, stdout=_RESULT + "\n")
    _reply(state, "sudo -n -v", wait_for="renew-gate")
    argv = [sys.executable, "-c", _SESSION_PIDS + _CLIENT, holder]
    with _process(argv, env) as client:
        _wait_for(lambda: any(c["args"] == ["-n", "-v"] for c in calls()))
        # The client has collected the feed's status, so it knows of the delivery.
        _wait_for(lambda: _reaped(int((home / "feed.pid").read_text())))
        # Ctrl-C reaches the client and a local holder's start session together.
        for pid in (client.pid, int((home / "start.pid").read_text())):
            os.kill(pid, signal.SIGINT)
        (home / "renew-gate").touch()
        _, stderr = client.communicate(timeout=8)
    assert client.returncode == hook_status, stderr
    assert b"interrupted" not in stderr
    assert (remote / "start-verdict").exists() == (hook_status == 0)
    _assert_clean(remote_env)


@pytest.mark.parametrize("setup", ["office"], indirect=True)
@pytest.mark.parametrize("session", ["feed", "start"])
def test_refused_session_ends_the_waiting_start(
    setup, th_env, state, monkeypatch, capfd, session
):
    _, _, _, remote_env = setup
    env, _ = th_env
    env["TUNNELHOLDER_TEST_WAIT"] = "30" if session == "feed" else "2"
    _reply(state, _HELPER, stdout=_RESULT + "\n")
    session_args = interface.session_args

    def refused_session(config, holder, verb, *args, **kwargs):
        argv = session_args(config, holder, verb, *args, **kwargs)
        if verb == session:
            refusal = {
                argv[-1]: {
                    "code": 255,
                    "stderr": "ssh: connect to host vm port 22: Connection refused\n",
                }
            }
            state.update(lambda data: data["hosts"]["vm"].update(refusal))
        return argv

    monkeypatch.setattr(interface, "session_args", refused_session)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    began = time.monotonic()
    assert main(["tunnel", "up", "campus", "--on", "office"]) == 1
    assert time.monotonic() - began < 15
    result = capfd.readouterr()
    error = {
        "feed": "error: Could not send the login result.",
        "start": "error: Could not start 'campus' on 'office' (exit 255).",
    }[session]
    assert [line for line in result.err.splitlines() if line.startswith("error: ")] == [
        error
    ]
    if session == "feed":
        _assert_clean(remote_env)
    else:
        assert "ssh: connect to host vm port 22: Connection refused" in result.err


@pytest.mark.parametrize("setup", ["lab"], indirect=True)
def test_ready_of_another_version_advises_provision(setup, th_env, calls, monkeypatch):
    _, holder, _, remote_env = setup
    env, _ = th_env
    parse = interface._object

    def newer_ready(raw):
        reply = parse(raw)
        return {**reply, "interface": 2} if "ready" in reply else reply

    monkeypatch.setattr(interface, "_object", newer_ready)
    with pytest.raises(ActionFailed) as failure:
        _invoke(setup, env)
    assert failure.value.exit_code == 1
    assert [p.fix for p in failure.value.problems] == [f"th holder provision {holder}"]
    assert not any(c["program"] == _HELPER for c in calls())
    _assert_clean(remote_env)
