import fcntl
import json
import os
import select
import shlex
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.ssh.render import render_text
from tunnelholder.tunnel import handoff

_CONFIG = """
default_holder = "local"

[holder.local]
kind = "local"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[holder.guest]
kind = "lima"
ssh_port = 2233
start_timeout = "5s"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["192.0.2.8"]

[tunnel.tailnet]
kind = "tailscale"

[destination.desk]
host = "100.64.0.2"
port = 2222
tunnel = "tailnet"
routes = ["guest", "office"]
"""
_RESULT = "HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc\n"
_SUDO_DIAGNOSTIC = "sudo: a terminal is required to read the password"
_LOGIN = "https://login.example.org/enroll"
_HELPER = "openconnect-sso"
_BATCH = {"BatchMode=yes", "ConnectTimeout=10"}
_TERMINAL_OPTIONS = {"-T", "-n", "ForwardX11=no"}


def _program_calls(calls, program):
    return [call for call in calls() if call["program"] == program]


def _ssh_calls(calls):
    return [
        call["args"] for call in _program_calls(calls, "ssh") if "event" not in call
    ]


def _sessions(calls):
    return [
        (args, shlex.split(args[-1])[6])
        for args in _ssh_calls(calls)
        if "-G" not in args and "tunnelholder agent " in args[-1]
    ]


def _assert_batch(calls):
    ssh = _ssh_calls(calls)
    assert ssh
    assert all(_BATCH <= set(args) for args in ssh)


def _assert_no_terminal(args):
    assert _BATCH | _TERMINAL_OPTIONS <= set(args)
    assert "-t" not in args


def _reply(state, program, **reply):
    state.update(lambda data: data["replies"].update({program: reply}))


@pytest.fixture
def configured(th_env, loopback_holder, state, calls):
    env, home = th_env
    askpass = home / "askpass"
    askpass.write_text('#!/bin/sh\ntouch "$0.ran"\nexit 1\n', encoding="utf-8")
    askpass.chmod(0o700)
    env.update(
        DISPLAY=":99",
        WAYLAND_DISPLAY="wayland-test",
        WAYLAND_SOCKET="7",
        SUDO_ASKPASS=str(askpass),
        SSH_ASKPASS=str(askpass),
        SSH_ASKPASS_REQUIRE="force",
        TUNNELHOLDER_TEST_WAIT="12",
    )

    path = paths.config_path(env)
    path.parent.mkdir(parents=True)
    path.write_text(_CONFIG, encoding="utf-8")
    config = load_config(path, env=env)
    ssh = paths.ssh_config_path(env)
    ssh.parent.mkdir(mode=0o700)
    ssh.write_text(render_text(config, env), encoding="utf-8")
    _reply(state, _HELPER, stdout=_RESULT)
    yield {"local": home, "office": loopback_holder("vm")}
    assert not (home / "askpass.ran").exists()
    assert not [call for call in calls() if call.get("event") in {"tty", "askpass"}]


def _action(invoke, verb, holder, *, no_input=True, **options):
    args = ("tunnel", verb, "campus", "--on", holder, "--json")
    if no_input:
        args += ("--no-input",)
    return invoke(*args, **options)


def _envelope(result, status):
    assert result.returncode == status, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def _single_problem(result, code):
    envelope = _envelope(result, 1)
    assert envelope["data"] == {}
    [problem] = envelope["problems"]
    assert problem["code"] == code, result.stderr
    return problem


def _password_failure(problem):
    assert problem == {
        "code": "holder-action",
        "message": "Sudo failed. Nothing was changed.",
        "fix": None,
    }


def _record(home):
    return home / ".local/state/tunnelholder/tunnels/campus.json"


@pytest.fixture
def guest_askpass(configured, holder, state):
    if holder == "office":
        recorder = configured[holder] / "askpass"
        recorder.write_text('#!/bin/sh\n: > "$0.ran"\nexit 1\n', encoding="utf-8")
        recorder.chmod(0o700)
        _reply(
            state,
            "ssh separate-session vm",
            agent_verbs=["start", "stop"],
            environment={
                "DISPLAY": ":0",
                "WAYLAND_DISPLAY": "wayland-0",
                "WAYLAND_SOCKET": "9",
                "SUDO_ASKPASS": str(recorder),
            },
        )
    yield
    if holder == "office":
        assert not recorder.with_suffix(".ran").exists()


def _assert_sudo(calls, holder="local"):
    prompts = [
        call
        for call in _program_calls(calls, "sudo")
        if call.get("event") == "password-required"
    ]
    assert len(prompts) == 1
    if holder == "local":
        assert prompts[0]["environment"] == {"SSH_ASKPASS_REQUIRE": "never"}
        assert prompts[0]["stdin_is_null"]
    else:
        assert prompts[0]["environment"] == {}


@pytest.mark.parametrize("holder", ["office", "local"])
def test_sudo_up_fails_before_login(
    configured, run_th, guest_askpass, state, calls, holder
):
    _reply(state, "sudo -v", password_required=True)
    result = _action(run_th, "up", holder)
    _password_failure(_single_problem(result, "holder-action"))
    assert _SUDO_DIAGNOSTIC in result.stderr
    assert not any(
        call["args"] != ["--version"] for call in _program_calls(calls, _HELPER)
    )
    if holder == "office":
        _assert_batch(calls)
        [start] = [args for args, verb in _sessions(calls) if verb == "start"]
        _assert_no_terminal(start)
    _assert_sudo(calls, holder)
    assert not _record(configured[holder]).exists()


@pytest.mark.parametrize("holder", ["office", "local"])
def test_sudo_down_preserves_live_tunnel(
    configured, run_th, guest_askpass, state, calls, holder
):
    assert _envelope(_action(run_th, "up", holder), 0)["ok"]
    record = _record(configured[holder])
    before = record.read_bytes()
    _reply(state, "sudo -v", password_required=True)
    result = _action(run_th, "down", holder)
    problem = _single_problem(result, "holder-action")
    assert problem["message"] == "Program 'sudo' exited with code 1."
    assert _SUDO_DIAGNOSTIC in result.stderr
    assert record.read_bytes() == before
    if holder == "office":
        _assert_batch(calls)
        [stop] = [args for args, verb in _sessions(calls) if verb == "stop"]
        _assert_no_terminal(stop)
    _assert_sudo(calls, holder)


@pytest.mark.parametrize("role", ["foreground", "leader"])
def test_controlling_terminal_roles(configured, run_th_controlling, state, calls, role):
    _reply(state, "sudo -v", password_required=True)
    result = _action(run_th_controlling, "up", "local", role=role)
    # The terminal combines stderr and stdout, including the raw sudo diagnostic.
    lines = result.stdout.splitlines()
    result.stdout = lines[-1] if lines else ""
    if sys.platform == "darwin" and role == "leader":
        problem = _single_problem(result, "no-input-terminal")
        assert (
            problem["message"]
            == "--no-input could not give up the controlling terminal."
        )
        master = run_th_controlling(
            "master", "up", "vm", "--json", "--no-input", role=role
        )
        _single_problem(master, "no-input-terminal")
        assert calls() == []
    else:
        _password_failure(_single_problem(result, "holder-action"))
        assert any(_SUDO_DIAGNOSTIC in line for line in lines[:-1])
        _assert_sudo(calls)


@pytest.mark.parametrize("verb", ["up", "down"])
@pytest.mark.parametrize("mode", ["ask", "autoask"])
def test_confirmation_refused_before_sessions(
    configured, th_env, run_th, calls, verb, mode
):
    env, home = th_env
    with paths.ssh_config_path(env).open("a", encoding="utf-8") as config:
        config.write(
            f"\nHost vm\n    ControlMaster {mode}\n    ControlPath {home}/master\n"
        )
    result = _action(run_th, verb, "office")
    problem = _single_problem(result, "no-input-confirm")
    assert "ControlMaster ask or autoask" in problem["message"]
    assert problem["fix"] == "Run the command without --no-input."
    [query] = _ssh_calls(calls)
    assert "-G" in query
    _assert_batch(calls)
    assert _envelope(_action(run_th, verb, "office", no_input=False), 0)["ok"]
    plain_calls = _ssh_calls(calls)[1:]
    assert plain_calls and not any(_BATCH & set(args) for args in plain_calls)
    assert any("-t" in args for args in plain_calls)


@pytest.mark.parametrize(
    "verb, pattern", [("down", "*tunnelholder*"), ("up", "* agent ready*")]
)
def test_command_specific_confirmation(
    configured, th_env, run_th, calls, state, verb, pattern
):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    config.write_text(
        f'Match host vm command "{pattern}"\n    ControlMaster autoask\n'
        "Host vm\n    ControlMaster auto\n    RemoteCommand tmux attach\n"
        + config.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    probe = subprocess.run(
        [state.load()["real_ssh"], "-G", "-F", str(config), "alice@vm"],
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
        check=False,
    )
    if "unsupported match attribute command" in probe.stderr.lower():
        pytest.skip("ssh lacks Match command")
    assert probe.returncode == 0, probe.stderr
    assert "controlmaster auto" in probe.stdout.splitlines()
    problem = _single_problem(_action(run_th, verb, "office"), "no-input-confirm")
    assert problem["fix"] == "Run the command without --no-input."
    if verb == "down":
        assert _ssh_calls(calls) and all("-G" in args for args in _ssh_calls(calls))
    else:
        assert "ready" not in [name for _, name in _sessions(calls)]
    assert _envelope(_action(run_th, verb, "office", no_input=False), 0)["ok"]


def test_jump_authentication_fails_for_tunnel_and_master(
    configured, th_env, run_th_controlling, calls, state
):
    env, home = th_env
    with paths.ssh_config_path(env).open("a", encoding="utf-8") as config:
        config.write(
            f"\nHost vm\n    ProxyJump gate\n    ControlPath {home}/master\n"
            "Host gate\n    HostName gate.example.org\n"
        )
    _reply(state, "ssh password gate", password_required=True)
    _single_problem(
        _action(run_th_controlling, "up", "office", role="foreground"),
        "holder-unreachable",
    )
    result = run_th_controlling("master", "up", "vm", "--no-input", "--json")
    result.stdout = result.stdout.splitlines()[-1]
    envelope = _envelope(result, 1)
    assert envelope["data"] == {"routes": [{"alias": "vm", "result": "failed"}]}
    assert [problem["code"] for problem in envelope["problems"]] == ["program-failed"]
    options = _ssh_calls(calls)
    jumps = [args for args in options if "-W" in args]
    outer = [args for args in options if "-W" not in args]
    assert len(jumps) == 2 and all(not _BATCH & set(args) for args in jumps)
    assert all(_BATCH <= set(args) for args in outer)
    assert any("-G" in args for args in outer)
    assert any("-O" in args and "check" in args for args in outer)
    assert any({"-M", "-N", "-f"} <= set(args) for args in outer)


def test_successful_remote_start_preserves_payloads(configured, run_th, state, calls):
    _reply(state, "ssh separate-session vm", agent_verbs=["start"])
    assert _envelope(_action(run_th, "up", "office"), 0)["data"] == {
        "tunnel": "campus",
        "holder": "office",
    }
    _assert_batch(calls)
    sessions = {verb: args for args, verb in _sessions(calls)}
    assert set(sessions) == {"hello", "request", "start", "ready", "feed"}
    for verb in ("hello", "ready"):
        assert "-n" in sessions[verb]
    for verb in ("request", "feed"):
        assert "-n" not in sessions[verb]
    _assert_no_terminal(sessions["start"])
    assert _agent_call(calls, "start")["stdin_is_null"]
    assert len(_program_calls(calls, "openconnect")) == 1
    assert _record(configured["office"]).is_file()


def test_lima_start_relays_enrollment(
    configured, loopback_holder, run_th, calls, state
):
    loopback_holder("guest")
    state.update(lambda data: data.update(services={"tailscale": "started"}))
    _reply(state, "tailscale up", stderr=f"{_LOGIN}\n")
    result = run_th("tunnel", "up", "tailnet", "--on", "guest", "--json", "--no-input")
    assert _envelope(result, 0)["ok"]
    assert _LOGIN in result.stderr
    _assert_batch(calls)
    [start] = [args for args, verb in _sessions(calls) if verb == "start"]
    _assert_no_terminal(start)


@pytest.mark.parametrize("phase", ["service", "backend", "enrollment"])
def test_cancel_lima_start(configured, loopback_holder, th_env, calls, state, phase):
    env, root = th_env
    requests = loopback_holder("guest") / "run/tunnelholder/requests"
    _reply(state, "ssh separate-session guest", agent_verbs=["start"])
    gate = root / "resume"
    service = "stopped" if phase == "service" else "started"
    backend = "Starting" if phase == "backend" else "Stopped"
    state.update(
        lambda d: d.update(services={"tailscale": service}, backend_state=backend)
    )
    if phase == "service":
        _reply(state, "rc-service tailscale start", wait_for=gate.name)
    elif phase == "enrollment":
        _reply(state, "tailscale up", stderr=f"{_LOGIN}\n", wait_for=gate.name)

    args = ("tunnel", "up", "tailnet", "--on", "guest", "--json", "--no-input")
    with _background_th(*args, env=env) as client:
        try:
            agent = _wait_for(lambda: _agent_call(calls, "start"), "the start agent")
            if phase == "backend":
                _wait_for(lambda: _program_calls(calls, "tailscale"), "backend status")
            else:
                command = _wait_for(
                    lambda: next(
                        (c for c in calls() if c.get("event") == "waiting"), None
                    ),
                    "the pending command",
                )
                if phase == "enrollment":
                    assert select.select([client.stderr], [], [], 2)[0]
                    assert _LOGIN in client.stderr.readline()
                    assert state.load()["backend_state"] == "Running"
            assert list(requests.glob("*.json"))
            os.killpg(client.pid, signal.SIGTERM)
            _wait_for(
                lambda: _agent_call(calls, "start", event="channel-closed"),
                "the SSH channel to close",
            )
            if phase == "backend":
                state.update(lambda data: data.update(backend_state="Stopped"))
            exited = _wait_for(
                lambda: _agent_call(calls, "start", event="agent-exit"),
                "the interrupted agent to exit",
                timeout=2,
            )
            assert exited["agent_pid"] == agent["agent_pid"]
            assert exited["status"] == 1
            if phase != "backend":
                for pid in (command["pid"], command["sudo_pid"]):
                    assert _ps(pid, "state")[:1] in {"", "Z"}
            _finish(client)
        finally:
            gate.touch()
    assert not list(requests.glob("*.json"))
    actions = [
        c["args"][0] for c in _program_calls(calls, "tailscale") if "event" not in c
    ]
    assert "down" not in actions
    assert ("up" in actions) == (phase == "enrollment")
    assert state.load()["backend_state"] == (
        "Running" if phase == "enrollment" else "Stopped"
    )


def test_tailnet_read_only_sessions_are_batch(configured, run_th, calls, state):
    state.update(lambda data: data.update(backend_state="Running"))
    result = run_th("tunnel", "up", "tailnet", "--on", "office", "--json", "--no-input")
    assert _envelope(result, 0)["ok"]
    _assert_batch(calls)
    sessions = _sessions(calls)
    assert [verb for _, verb in sessions] == ["hello", "report"]
    assert all("ControlMaster=no" in args for args, _ in sessions)
    assert "-n" not in sessions[-1][0]


def _agent_call(calls, verb, *, event=None):
    return next(
        (
            call
            for call in _program_calls(calls, "ssh")
            if "agent_pid" in call
            and call.get("event") == event
            and shlex.split(call["args"][-1])[6] == verb
        ),
        None,
    )


def _wait_for(predicate, detail, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.02)
    pytest.fail(f"Timed out waiting for {detail}.")


def _ps(pid, field):
    return subprocess.run(
        ["/bin/ps", "-ww", "-o", f"{field}=", "-p", str(pid)],
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    ).stdout.strip()


def _group_members(group):
    result = subprocess.run(
        ["pgrep", "-g", str(group)],
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return [int(pid) for pid in result.stdout.split()]


def _agent_in_group(group, verb):
    return next(
        (
            pid
            for pid in _group_members(group)
            if f"tunnelholder agent {verb} " in _ps(pid, "args")
        ),
        None,
    )


def _waiting_for_lock(pid, lock):
    if not _ps(pid, "state").startswith("S"):
        return False
    if sys.platform == "darwin":
        # A sleeping agent with the lock file open has reached its flock retry.
        return (
            subprocess.run(
                [
                    "/usr/sbin/lsof",
                    "-nP",
                    "-a",
                    "-p",
                    str(pid),
                    "-t",
                    str(lock.resolve()),
                ],
                capture_output=True,
                timeout=2,
                check=False,
            ).returncode
            == 0
        )
    try:
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if fd.samefile(lock):
                    return True
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        return False
    return False


@contextmanager
def _lock(home):
    path = _record(home).with_name(".lock")
    paths.private_dir(path.parent.parent)
    paths.private_dir(path.parent)
    with path.open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield path


@contextmanager
def _background_th(*args, env):
    argv = [sys.executable, "-m", "tunnelholder", *args]
    with subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)


def _finish(process):
    stdout, stderr = process.communicate(timeout=5)
    return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)


def _assert_group_exited(group):
    _wait_for(
        lambda: (
            not any(
                status and not status.startswith("Z")
                for pid in _group_members(group)
                if (status := _ps(pid, "state"))
            )
        ),
        f"process group {group} to exit",
    )


@pytest.mark.parametrize("holder", ["local", "office"])
def test_cancel_down_while_lock_is_held(
    configured, th_env, run_th, state, calls, holder
):
    env, _ = th_env
    home = configured[holder]
    assert _envelope(_action(run_th, "up", holder), 0)["ok"]
    if holder == "office":
        _reply(state, "ssh separate-session vm", agent_verbs=["stop"])
    record = _record(home)
    before = record.read_bytes()
    num_sudo = len(_program_calls(calls, "sudo"))
    with (
        _lock(home) as lock,
        _action(_background_th, "down", holder, env=env) as client,
    ):
        if holder == "office":
            call = _wait_for(
                lambda: _agent_call(calls, "stop"), "the separate SSH agent"
            )
            pid = call["agent_pid"]
            assert os.getsid(pid) == pid
        else:
            pid = _wait_for(
                lambda: _agent_in_group(client.pid, "stop"), "the local agent"
            )
        _wait_for(
            lambda: _waiting_for_lock(pid, lock), "the stop agent to contend for flock"
        )
        os.killpg(client.pid, signal.SIGTERM)
        if holder == "office":
            exited = _wait_for(
                lambda: _agent_call(calls, "stop", event="agent-exit"),
                "SSH to reap the interrupted agent with the lock still held",
                timeout=2,
            )
            assert exited["status"] == 1
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        _finish(client)
        _assert_group_exited(client.pid)
    time.sleep(2)
    assert len(_program_calls(calls, "sudo")) == num_sudo
    assert record.read_bytes() == before


@pytest.mark.parametrize("verb, agent_verb", [("up", "start"), ("down", "stop")])
def test_hangup_checked_with_lock_acquired(
    configured, th_env, run_th, state, calls, verb, agent_verb
):
    env, root = th_env
    home = configured["office"]
    record = _record(home)
    if verb == "down":
        assert _envelope(_action(run_th, "up", "office"), 0)["ok"]
    before = record.read_bytes() if record.exists() else None
    launches = len(_program_calls(calls, "openconnect"))
    sudo = len(_program_calls(calls, "sudo"))
    gate = root / "close-stdout"
    _reply(
        state,
        "ssh separate-session vm",
        agent_verbs=[agent_verb],
        close_stdout=gate.name,
    )
    child_env = {**env, "TUNNELHOLDER_TEST_LOCK_INTERVAL": "1.5"}
    with _action(_background_th, verb, "office", env=child_env) as client:
        frozen = None
        try:
            with _lock(home) as lock:
                call = _wait_for(
                    lambda: _agent_call(calls, agent_verb), "the separate SSH agent"
                )
                pid = call["agent_pid"]
                _wait_for(
                    lambda: _waiting_for_lock(pid, lock),
                    "the agent to contend for flock",
                )
                # Pause the retry until the channel closes and the lock is free.
                os.kill(pid, signal.SIGSTOP)
                frozen = pid
                _wait_for(
                    lambda: _ps(pid, "state").startswith("T"), "the agent to stop"
                )
                gate.touch()
                _wait_for(
                    lambda: _agent_call(calls, agent_verb, event="channel-closed"),
                    "the SSH stdout reader to close",
                )
        finally:
            if frozen is not None:
                os.kill(frozen, signal.SIGCONT)
        exited = _wait_for(
            lambda: _agent_call(calls, agent_verb, event="agent-exit"),
            "the agent to exit after acquiring the lock",
            timeout=2,
        )
        result = _finish(client)
    assert (
        _single_problem(result, "holder-action")["message"]
        == "Tunnel change interrupted."
    )
    assert exited["status"] == 1
    assert len(_program_calls(calls, "openconnect")) == launches
    if verb == "down":
        assert len(_program_calls(calls, "sudo")) == sudo
        assert record.read_bytes() == before
    else:
        assert not record.exists()


def test_remote_agent_cancels_during_login(configured, th_env, calls, state):
    env, root = th_env
    remote = configured["office"]
    _reply(state, "ssh separate-session vm", agent_verbs=["start"])
    _reply(
        state, _HELPER, stdout=_RESULT, pid_file="login.pid", wait_for="finish-login"
    )
    with _action(_background_th, "up", "office", env=env) as client:
        call = _wait_for(lambda: _agent_call(calls, "start"), "the separate SSH agent")
        login_pid = root / "login.pid"
        _wait_for(
            lambda: login_pid.is_file() and login_pid.stat().st_size,
            "the helper to start",
        )
        runtime = remote / "run/tunnelholder"
        assert list(runtime.glob("campus.*"))
        assert list((runtime / "requests").glob("*.json"))
        os.killpg(client.pid, signal.SIGTERM)
        exited = _wait_for(
            lambda: _agent_call(calls, "start", event="agent-exit"),
            "the login-waiting agent to exit",
            timeout=2,
        )
        assert exited["status"] == 1
        _single_problem(_finish(client), "interrupted")
        with pytest.raises(ProcessLookupError):
            os.kill(call["agent_pid"], 0)
        with pytest.raises(ProcessLookupError):
            os.kill(int(login_pid.read_text()), 0)
    assert not list(runtime.glob("campus.*"))
    assert not list((runtime / "requests").glob("*.json"))
    assert not _record(remote).exists()
    assert not _program_calls(calls, "openconnect")


@pytest.mark.parametrize("no_input", [True, False], ids=["no-input", "plain"])
def test_sigterm_after_launch_finishes_verified_start(
    configured, th_env, run_th, state, calls, no_input
):
    env, home = th_env
    gate = home / "launcher-return"
    _reply(state, "openconnect", wait_for=gate.name, require_default_sigterm=True)
    record = _record(configured["local"])
    pid_file = record.with_suffix(".pid")
    with _action(_background_th, "up", "local", env=env, no_input=no_input) as client:
        try:
            _wait_for(
                lambda: pid_file.is_file() and pid_file.stat().st_size,
                "the backgrounded OpenConnect PID to be published",
            )
            assert _agent_in_group(client.pid, "start")
            assert not record.exists()
            os.killpg(client.pid, signal.SIGTERM)
        finally:
            gate.touch()
        assert _envelope(_finish(client), 0)["ok"]
    assert record.is_file()
    assert state.load()["interfaces"]["th-campus"] == "UP"
    assert any("dev th-campus" in route for route in state.load()["routes"].values())
    assert _envelope(_action(run_th, "down", "local"), 0)["ok"]
    assert not record.exists()


def test_sigterm_after_login_cancels_contended_start(configured, th_env, calls):
    env, _ = th_env
    home = configured["local"]
    with _lock(home) as lock, _action(_background_th, "up", "local", env=env) as client:
        pid = _wait_for(
            lambda: _agent_in_group(client.pid, "start"), "the local start agent"
        )
        _wait_for(
            lambda: _waiting_for_lock(pid, lock), "the start agent to contend for flock"
        )
        assert any(
            call["args"] == ["-n", "-v"] for call in _program_calls(calls, "sudo")
        )
        os.killpg(client.pid, signal.SIGTERM)
        result = _finish(client)
        assert (
            _single_problem(result, "holder-action")["message"]
            == "Tunnel start interrupted."
        )
        _assert_group_exited(client.pid)
    time.sleep(2)
    assert not _program_calls(calls, "openconnect")
    assert not _record(home).exists()


def test_login_reader_preserves_eof_and_deadline():
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb"), os.fdopen(write_fd, "wb") as writer:
        writer.write(b"partial")
        writer.flush()
        with pytest.raises(ActionFailed) as failure:
            handoff._read_output(read_fd, time.monotonic() + 0.05)
        assert [problem.code for problem in failure.value.problems] == ["login-timeout"]
        writer.write(b"finished")
        writer.close()
        assert handoff._read_output(read_fd, None) == b"finished"
