"""Exercise the OpenVPN answer protocol and its process lifetimes."""

import json
import os
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager, suppress
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import _finish_password_helpers, _test_home
from standins.driver import install
from standins.ovpn_server import (
    BANNER,
    DESTINATION_PORT,
    DESTINATIONS,
    openvpn_program,
    openvpn_server,
    wait_for,
)
from test_no_input import _sessions as _ssh_sessions
from test_no_input import _single_problem
from test_openvpn_login import _terminal_read, _without_input
from test_openvpn_namespace import configure as configure_namespace
from test_openvpn_real import _password_resident
from test_openvpn_system import _NAME, _PASSWORD, _USERNAME, _success, reply
from test_openvpn_system import vpn as vpn

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import answer, credentials, handoff, ovpn

_CODE1, _CODE2 = "384079", "183265"
_CHALLENGE = 'static-challenge "Enter a code:" 0\n'
_QUESTION = b'{"question": "password"}\n'
_TOKEN_VALUE = "synthetic-token-572bc"
_QUESTION_NOTICE = "OpenVPN asked for a password."


def _invoke(env, *args):
    return subprocess.run(
        [sys.executable, "-m", "tunnelholder", *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _terminal(env, args, prompts):
    master, slave = os.openpty()
    try:
        with subprocess.Popen(
            [sys.executable, "-m", "tunnelholder", *args],
            env=env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        ) as child:
            os.close(slave)
            slave = None
            deadline = time.monotonic() + 12
            shown = bytearray()
            try:
                for prompt, text in prompts:
                    while prompt.encode() not in shown:
                        data = _terminal_read(master, deadline)
                        assert data, shown
                        shown.extend(data)
                    os.write(master, text.encode() + b"\n")
                while data := _terminal_read(master, deadline):
                    shown.extend(data)
                status = child.wait(timeout=2)
                return subprocess.CompletedProcess(
                    args, status, shown.decode(errors="replace"), ""
                )
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        if slave is not None:
            os.close(slave)
        os.close(master)


def _helper(vpn, state="connected"):
    def find():
        identity, current = answer.helper_snapshot(vpn.holder, _NAME, vpn.env)
        return identity if current == state else None

    return wait_for(find, timeout=5, description=f"password helper state {state!r}")


def _relay(pid, request, *, other_than=None):
    def find():
        result = subprocess.run(
            ["pgrep", "-P", str(pid)], capture_output=True, text=True, check=False
        )
        for text in result.stdout.splitlines():
            child = int(text)
            if child == other_than:
                continue
            result = subprocess.run(
                ["/bin/ps", "-ww", "-o", "args=", "-p", str(child)],
                capture_output=True,
                text=True,
                check=False,
            )
            if f"agent credentials {_NAME} --request {request}" in result.stdout:
                return child
        return None

    return wait_for(find, timeout=8, description="credential relay for the request")


def _log(vpn):
    return paths.state_dir(vpn.env) / "answer" / f"{vpn.holder}.{_NAME}.log"


def _record(vpn):
    return records.read(_NAME, vpn.holder_env)


def _management(calls):
    return [call for call in calls() if call["program"] == "openvpn-management"]


def _answers(calls, count, *, timeout=2):
    def check():
        seen = _management(calls)
        return seen if len(seen) == count else None

    return wait_for(check, timeout=timeout, description=f"{count} management commands")


def _trigger(vpn, marker="ask-again"):
    (vpn.remote / marker).touch()


def _assert_private(vpn, calls, *secrets):
    for call in calls():
        assert all(
            value not in argument for value in secrets for argument in call["args"]
        )
    for path in vpn.home.rglob("*"):
        if (
            path.is_symlink()
            or not path.is_file()
            or path.name in {"calls.jsonl", "state.json", "config.toml"}
        ):
            continue
        with suppress(FileNotFoundError):
            raw = path.read_bytes()
            assert all(value.encode() not in raw for value in secrets), str(path)


def _command(vpn, *, delay=0, fault=None, null_input=False):
    path = vpn.home / "bin" / "password-fixture"
    path.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        "home = Path.home()\n"
        f"if {null_input!r}:\n"
        "    assert os.path.samestat(os.fstat(0), os.stat(os.devnull))\n"
        "    assert sys.stdin.buffer.read() == b''\n"
        "with (home / 'password-count').open('a') as counts:\n"
        "    counts.write('called\\n')\n"
        "value = json.loads((home / 'state.json').read_text())['fixture_password']\n"
        "if (home / 'delay-password').is_file():\n"
        f"    time.sleep({delay})\n"
        "if (home / 'fail-password').is_file():\n"
        "    print(value, file=sys.stderr)\n"
        f"    raise SystemExit({fault or 9})\n"
        "print(value)\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize("typed", [False, True])
def test_start_answer_status_and_down(vpn, calls, typed):
    _command(vpn)
    if typed:
        vpn.config.write_text(
            vpn.config.read_text().replace(
                'password_command = ["password-fixture"]\n', ""
            )
        )
        started = _terminal(
            vpn.env,
            ("tunnel", "up", _NAME),
            [(f"Password for {_NAME}:", _PASSWORD)],
        )
    else:
        started = vpn.invoke("up")
    _success(started, "Tunnel 'vpn' is up.")
    identity = _helper(vpn)
    record = _record(vpn)
    old = _relay(identity[0], record["request"])
    _trigger(vpn)
    assert all(call["args"][1] == "matched" for call in _answers(calls, 4))
    new = _relay(identity[0], record["request"], other_than=old)
    assert _QUESTION_NOTICE in _log(vpn).read_text()
    assert answer._process_start(old) is None and new != old
    if not typed:
        assert (vpn.home / "password-count").read_text().splitlines() == ["called"] * 2
    _success(
        _invoke(vpn.env, "tunnel", "status", _NAME), "  password helper: connected"
    )
    status = _invoke(vpn.env, "status", "--json")
    rows = json.loads(status.stdout)["data"]["tunnels"]
    assert (
        next(row["password_helper"] for row in rows if row["holder"] == vpn.holder)
        == "connected"
    )
    _assert_private(vpn, calls, _USERNAME, _PASSWORD)
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    assert answer.helper_snapshot(vpn.holder, _NAME, vpn.env) == (None, None)
    assert answer._process_start(identity[0]) is None
    assert answer._process_start(new) is None


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_changed_kind_omits_helper_but_stops_recorded_openvpn(vpn):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    helper = _helper(vpn)
    vpn.config.write_text(
        vpn.config.read_text().split("[tunnel.vpn]")[0]
        + '[tunnel.vpn]\nkind = "anyconnect"\nserver = "vpn.example.org"\n'
    )
    result = _invoke(vpn.env, "tunnel", "status", _NAME)
    assert result.returncode == 0 and "password helper" not in result.stdout
    rows = json.loads(_invoke(vpn.env, "status", "--json").stdout)["data"]["tunnels"]
    row = next(row for row in rows if row["holder"] == vpn.holder)
    assert row["kind"] == "anyconnect" and "password_helper" not in row
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    assert _record(vpn) is None and answer._process_start(helper[0]) is None


@pytest.mark.parametrize("choice", ["holder", None])
def test_other_choices_have_no_helper_even_after_profile_moves(vpn, calls, choice):
    vpn.configure(choice)
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    assert not _log(vpn).exists()
    assert not any("agent credentials" in " ".join(call["args"]) for call in calls())
    vpn.profile.unlink()
    result = _invoke(vpn.env, "tunnel", "status", _NAME)
    assert result.returncode == 0 and "password helper" not in result.stdout
    rows = json.loads(_invoke(vpn.env, "status", "--json").stdout)["data"]["tunnels"]
    assert all("password_helper" not in row for row in rows)


@contextmanager
def _direct_relay(vpn, request):
    config = load_config(vpn.config, env=vpn.env)
    argv = interface.session_args(
        config, vpn.holder, "credentials", _NAME, request=request, env=vpn.env
    )
    with subprocess.Popen(
        argv,
        env=vpn.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


def _question(child, timeout=2):
    assert select.select([child.stdout], [], [], timeout)[0]
    assert child.stdout.readline() == _QUESTION


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_relay_refuses_another_request_or_ineligible_record(vpn):
    vpn.configure("holder")
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    request = _record(vpn)["request"]
    wrong = "0" * 24 if request != "0" * 24 else "1" * 24

    def refused(request, message):
        with _direct_relay(vpn, request) as child:
            stdout, stderr = child.communicate(timeout=3)
            assert child.returncode == 3 and stdout == b""
            assert stderr.decode() == message + "\n"

    refused(wrong, "Tunnel 'vpn' was started again after this password helper began.")
    refused(request, "Tunnel 'vpn' does not ask the client for its password.")
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    refused(request, "Tunnel 'vpn' is not running on this holder.")


def _launch(vpn, request, *, no_input=False):
    answer.start_helper(
        load_config(vpn.config, env=vpn.env),
        vpn.holder,
        _NAME,
        credentials.Credentials(_USERNAME, None, None, None),
        request,
        vpn.env,
        no_input=no_input,
    )


def _helper_script(monkeypatch, setup):
    script = (
        "from tunnelholder import cli\n"
        "from tunnelholder.tunnel import answer\n"
        + setup
        + "\nraise SystemExit(cli.main())"
    )
    monkeypatch.setattr(
        interface, "_local_command", lambda: [sys.executable, "-c", script]
    )


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_log_open_failure_cannot_publish_readiness(vpn, monkeypatch):
    log = _log(vpn)
    log.parent.mkdir(parents=True, mode=0o700)
    log.touch()
    log.chmod(0o644)
    _helper_script(
        monkeypatch,
        "import time\n"
        "open_log = answer._open_log\n"
        "def delayed(*args):\n"
        "    time.sleep(0.3)\n"
        "    return open_log(*args)\n"
        "answer._open_log = delayed",
    )
    with pytest.raises(ActionFailed, match="Could not start password helper"):
        _launch(vpn, "a" * 24)
    assert answer.helper_snapshot(vpn.holder, _NAME, vpn.env) == (None, None)


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_overlapping_helper_launches_keep_current_request(vpn, monkeypatch, calls):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    old = _record(vpn)["request"]
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    current = _record(vpn)["request"]
    answer.stop_helper(vpn.holder, _NAME, vpn.env)

    # The delayed old launch publishes first and loses its first session.
    with monkeypatch.context() as patch:
        _helper_script(patch, "answer._one_relay = lambda *args: 1")
        _launch(vpn, old)
    stale = _helper(vpn, "retrying")
    _success(_invoke(vpn.env, "tunnel", "status", _NAME), "password helper: stopped")
    _success(vpn.invoke("up"), "Password helper started for 'vpn'.")
    helper = _helper(vpn)
    assert answer._process_start(stale[0]) is None
    _relay(helper[0], current)

    # In the opposite order neither an old launcher nor a duplicate may replace it.
    _launch(vpn, old)
    _launch(vpn, current)
    assert _helper(vpn) == helper
    _trigger(vpn)
    assert _answers(calls, 6)[-1]["args"] == ["password", "matched"]


def test_helper_process_mismatch_does_not_signal_live_process(th_env):
    env, _ = th_env
    files = answer._HelperFiles("local", _NAME, env)
    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read()"],
        stdin=subprocess.PIPE,
    ) as child:
        try:
            assert answer._process_start(child.pid) is not None
            with files.locked():
                files.pid.write_text(f"{child.pid} {'0' * 24} incorrect-start-time\n")
                files.state.write_text("connected\n")
            assert answer.helper_state("local", _NAME, env) is None
            answer.stop_helper("local", _NAME, env)
            assert child.poll() is None
        finally:
            child.stdin.close()


def test_relay_only_forwards_one_question_and_two_commands(vpn, state, calls):
    reply(
        state,
        username=_USERNAME,
        password=_PASSWORD,
        management_lines=[
            ">INFO:fixture",
            ">LOG:fixture",
            ">STATE:fixture",
            f">PASSWORD:Auth-Token:{_TOKEN_VALUE}",
        ],
    )
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    identity = _helper(vpn)
    request = _record(vpn)["request"]
    _relay(identity[0], request)
    wait_for(
        lambda: (
            _TOKEN_VALUE not in _log(vpn).read_text()
            and "session token." in _log(vpn).read_text()
        )
    )
    answer.stop_helper(vpn.holder, _NAME, vpn.env)
    _trigger(vpn, "reject-token")
    before = len(calls())
    for data in (
        b'{"command": "signal SIGTERM"}\n',
        b"not JSON\n",
        b'{"username": "u", "username": "u", "password": "p"}\n',
        json.dumps({"username": _USERNAME, "password": "break\nline"}).encode() + b"\n",
    ):
        with _direct_relay(vpn, request) as child:
            _question(child)
            stdout, stderr = child.communicate(data, timeout=3)
            assert child.returncode == 1 and stdout == b""
            assert stderr == b"The server issued a session token.\n"
            assert len(_management(calls)) == 2

    with _direct_relay(vpn, request) as child:
        _question(child)
        data = json.dumps({"username": _USERNAME, "password": _PASSWORD}).encode()
        stdout, stderr = child.communicate(data + b"\n", timeout=3)
        assert child.returncode == 0 and stdout == b""
        assert stderr == b"The server issued a session token.\n"
    commands = _answers(calls, 4)
    assert [call["args"] for call in commands[-2:]] == [
        ["username", "matched"],
        ["password", "matched"],
    ]
    assert all(call["program"] != "openvpn" for call in calls()[before:])
    _assert_private(vpn, calls, _USERNAME, _PASSWORD, _TOKEN_VALUE)


@pytest.mark.parametrize("late", [False, True])
def test_expired_question_confirms_no_management_write(monkeypatch, late):
    now = 0
    monkeypatch.setattr(answer, "time", SimpleNamespace(monotonic=lambda: now))
    sock, peer = socket.socketpair()
    stdin, client = socket.socketpair()
    with sock, peer, stdin, client:

        def ask(line):
            nonlocal now
            assert json.loads(line) == {"question": "password"}
            if late:
                client.sendall(b'{"username":"user","password":"pass"}\n')
            else:
                now = 10

        def verify():
            nonlocal now
            now = 10

        monkeypatch.setattr(answer.output, "out", ask)
        peer.sendall(b">PASSWORD:Need 'Auth' username/password\n")
        with pytest.raises(SystemExit) as result:
            answer._relay_exchange(sock, stdin.fileno(), verify)
        assert result.value.code == 4
        assert not select.select([peer], [], [], 0)[0]


def _sessions(monkeypatch, env, answers, scripts):
    """Run short relay processes with the same two streams as a holder session."""
    sessions = iter(scripts)

    def command(*args, **kwargs):
        return [
            sys.executable,
            "-c",
            "import select, sys, time\n"
            'def ask(): print(\'{"question": "password"}\', flush=True)\n'
            "def submitted():\n"
            "    ready = select.select([sys.stdin], [], [], 1)[0]\n"
            "    return ready and sys.stdin.readline()\n" + next(sessions),
        ]

    monkeypatch.setattr(interface, "session_args", command)
    delays, states = [], []
    monkeypatch.setattr(
        answer, "time", SimpleNamespace(monotonic=time.monotonic, sleep=delays.append)
    )
    monkeypatch.setattr(answer, "_EXCHANGE_WAIT", 0.3)
    try:
        answer._serve(
            SimpleNamespace(config=None, env=env),
            "local",
            _NAME,
            "a" * 24,
            answers,
            handoff._Cancellation(),
            states.append,
            StringIO(),
        )
    finally:
        answers.close()
    return states, delays


def test_confirmed_timeout_reuses_code_but_ambiguous_loss_spends_it(
    th_env, monkeypatch
):
    env, _ = th_env
    answers = answer._Answers(_NAME, None, env, _USERNAME, _PASSWORD, "concat", _CODE2)
    states, delays = _sessions(
        monkeypatch,
        env,
        answers,
        [
            "ask(); sys.exit(4 if submitted() else 1)",
            "ask(); sys.exit(255 if submitted() else 3)",
            "ask(); sys.exit(1 if submitted() else 4)",
            "time.sleep(0.6); sys.exit(3)",
        ],
    )
    assert delays == [5]
    assert "waiting for a code" in states
    assert states[-1] == "connected"


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_quiet_replacement_discards_unread_command_output(vpn, monkeypatch):
    _command(vpn, delay=0.4)
    (vpn.home / "delay-password").touch()
    answers = answer._Answers(
        _NAME, ("password-fixture",), vpn.env, _USERNAME, None, None, None
    )
    _, delays = _sessions(
        monkeypatch,
        vpn.env,
        answers,
        [
            "ask(); sys.exit(1 if submitted() else 4)",
            "from pathlib import Path\n"
            "(Path.home() / 'delay-password').unlink()\n"
            "time.sleep(0.6); ask(); sys.exit(3 if submitted() else 1)",
        ],
    )
    assert not delays
    assert (vpn.home / "password-count").read_text().splitlines() == ["called"] * 2


def test_lost_session_and_token_rejection_recover_then_bad_password_ends(
    vpn, state, calls
):
    reply(
        state,
        username=_USERNAME,
        password=[_PASSWORD] * 3 + ["second-fixture-password"],
    )
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    helper = _helper(vpn)
    request = _record(vpn)["request"]
    relay = _relay(helper[0], request)
    os.kill(relay, signal.SIGTERM)
    assert _helper(vpn, "retrying") == helper
    _trigger(vpn)
    _answers(calls, 4, timeout=8)
    _trigger(vpn, "reject-token")
    assert _answers(calls, 6, timeout=3)[-1]["args"] == ["password", "matched"]
    assert _helper(vpn) == helper
    _trigger(vpn)
    assert _answers(calls, 8)[-1]["args"] == ["password", "rejected"]
    wait_for(lambda: answer._process_start(helper[0]) is None)
    assert answer.helper_state(vpn.holder, _NAME, vpn.env) is None
    assert records.match(_record(vpn), vpn.holder_env).state == "gone"


def test_waiting_running_attachment_and_mismatched_remotes(vpn, calls):
    _command(vpn)
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    initial = _record(vpn)
    helper = _helper(vpn)
    _success(vpn.invoke("up"), "is already running.")
    assert _helper(vpn) == helper
    assert (vpn.home / "password-count").read_text().splitlines() == ["called"]
    answer.stop_helper(vpn.holder, _NAME, vpn.env)

    original = vpn.profile.read_text()
    vpn.profile.write_text(original.replace("1194", "1195"))
    _success(vpn.invoke("up"), "is already running.")
    assert answer.helper_state(vpn.holder, _NAME, vpn.env) is None
    assert (vpn.home / "password-count").read_text().splitlines() == ["called"]
    vpn.profile.write_text(original)

    before = len(calls())
    _success(vpn.invoke("up"), "Password helper started for 'vpn'.")
    assert _helper(vpn) != helper
    assert _record(vpn) == initial
    assert all(
        call["program"] != "sudo" and "agent start " not in " ".join(call["args"])
        for call in calls()[before:]
    )


def _codes(vpn, state):
    vpn.configure(challenge=_CHALLENGE)
    passwords = [
        ovpn.compose_password(_PASSWORD, code, "scrv1") for code in (_CODE1, _CODE2)
    ]
    reply(state, username=_USERNAME, password=passwords)
    return passwords


def _with_code(vpn, code):
    return _terminal(vpn.env, ("tunnel", "up", _NAME), [("Enter a code:", code)])


def test_challenge_code_waits_and_running_attach_asks_only_when_needed(
    vpn, state, calls
):
    passwords = _codes(vpn, state)
    _success(_with_code(vpn, _CODE1), "Tunnel 'vpn' is up.")
    old = _helper(vpn)
    request = _record(vpn)["request"]
    answer.stop_helper(vpn.holder, _NAME, vpn.env)
    _success(vpn.invoke("up"), "Password helper started for 'vpn'.")
    initial = _helper(vpn)
    assert initial != old
    _trigger(vpn)
    assert _helper(vpn, "waiting for a code") == initial
    assert len(_management(calls)) == 2
    _success(
        _invoke(vpn.env, "tunnel", "status", _NAME),
        "  password helper: waiting for a code",
    )
    _success(_with_code(vpn, _CODE2), "Password helper started for 'vpn'.")
    assert _helper(vpn) != initial
    assert _record(vpn)["request"] == request
    exchanged = _answers(calls, 4, timeout=4)
    assert exchanged[-1]["stdin"] == f'password "Auth" "{passwords[1]}"'
    _assert_private(vpn, calls, _PASSWORD, *passwords, _CODE1, _CODE2)


def test_no_input_running_challenge_keeps_waiting_helper(vpn, state, calls):
    _codes(vpn, state)
    _success(_with_code(vpn, _CODE1), "Tunnel 'vpn' is up.")
    initial = _helper(vpn)
    record = _record(vpn)
    answer.stop_helper(vpn.holder, _NAME, vpn.env)

    config = vpn.config.read_text()
    for field, missing in (
        ("username", f"user = {json.dumps(_USERNAME)}\n"),
        ("password", 'password_command = ["password-fixture"]\n'),
    ):
        vpn.config.write_text(config.replace(missing, "", 1))
        result = _without_input(vpn.env, "tunnel", "up", _NAME)
        assert f"needs a {field}" in _single_problem(result, "no-terminal")["message"]
        assert answer.helper_snapshot(vpn.holder, _NAME, vpn.env) == (None, None)
    vpn.config.write_text(config)

    result = _without_input(vpn.env, "tunnel", "up", _NAME)
    _success(result, "Password helper started for 'vpn'.")
    assert json.loads(result.stdout)["ok"]
    current = _helper(vpn)
    assert current != initial
    _trigger(vpn)
    assert _helper(vpn, "waiting for a code") == current

    result = _without_input(vpn.env, "tunnel", "up", _NAME)
    assert "needs a one-time code" in _single_problem(result, "no-terminal")["message"]
    assert all(
        prompt not in result.stderr
        for prompt in ("Username for", "Password for", "Enter a code:")
    )
    assert _helper(vpn, "waiting for a code") == current
    assert _record(vpn) == record
    assert len(_management(calls)) == 2


def test_slow_password_is_carried_to_next_relay_and_failures_stay_private(vpn, calls):
    _command(vpn, delay=12)
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    identity = _helper(vpn)
    request = _record(vpn)["request"]
    old = _relay(identity[0], request)
    (vpn.home / "delay-password").touch()
    _trigger(vpn)
    assert _answers(calls, 4, timeout=15)[-1]["args"] == ["password", "matched"]
    assert answer._process_start(old) is None
    assert (vpn.home / "password-count").read_text().splitlines() == ["called"] * 2
    (vpn.home / "delay-password").unlink()
    (vpn.home / "fail-password").touch()
    _trigger(vpn)
    assert _helper(vpn, "retrying") == identity
    assert len(_management(calls)) == 4
    _assert_private(vpn, calls, _PASSWORD)


@pytest.mark.parametrize("vpn", ["local"], indirect=True)
def test_down_does_not_drain_detached_password_command_descendant(vpn):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    helper = _helper(vpn)
    descendant = (
        "import os, time\n"
        "from pathlib import Path\n"
        "home = Path.home()\n"
        "(home / 'detached').write_text(str(os.getpid()))\n"
        "deadline = time.monotonic() + 9\n"
        "while not (home / 'done').exists() and time.monotonic() < deadline:\n"
        "    time.sleep(0.05)\n"
    )
    (vpn.home / "bin/password-fixture").write_text(
        f"#!{sys.executable}\n"
        "import subprocess, sys\n"
        f"subprocess.Popen([sys.executable, '-c', {descendant!r}], "
        "start_new_session=True)\n"
    )
    _trigger(vpn)
    marker = vpn.home / "detached"
    wait_for(lambda: marker.exists() and marker.read_text())
    pid = int(marker.read_text())
    try:
        _success(vpn.invoke("down"), "Stopped 'vpn'.")
        assert answer._process_start(helper[0]) is None
        assert answer._process_start(pid) is not None
    finally:
        (vpn.home / "done").touch()
        wait_for(lambda: answer._process_start(pid) is None)


@contextmanager
def _second_client(vpn, state):
    with _test_home() as home:
        client = _prepare_second_client(vpn, state, home)
        try:
            yield client
        finally:
            _finish_password_helpers(client.env)


def _prepare_second_client(vpn, state, home):
    install(home, state.root)
    (home / ".tunnelholder-test-home").touch()
    (home / "run").mkdir(mode=0o700)
    env = {
        **vpn.env,
        **{
            key: str(home / Path(value).relative_to(vpn.home))
            for key, value in vpn.env.items()
            if key.startswith("XDG_")
        },
        "HOME": str(home),
        "PATH": f"{home / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
        "TMPDIR": str(home / "tmp"),
    }
    Path(env["TMPDIR"]).mkdir()
    profile = home / "profile.ovpn"
    shutil.copyfile(vpn.profile, profile)
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    config.write_text(
        vpn.config.read_text()
        .replace('[holder.local]\nkind = "local"\n', "")
        .replace(str(vpn.profile), str(profile))
        .replace('password_command = ["password-fixture"]\n', ""),
        encoding="utf-8",
    )
    return SimpleNamespace(
        env=env,
        home=home,
        holder=vpn.holder,
        remote=vpn.remote,
        holder_env=vpn.holder_env,
        profile=profile,
        config=config,
        invoke=lambda verb: _invoke(env, "tunnel", verb, _NAME),
    )


def _make_helper_retry(vpn, helper, request):
    relay = _relay(helper[0], request)
    os.kill(relay, signal.SIGTERM)
    _helper(vpn, "retrying")
    next_relay = _relay(helper[0], request, other_than=relay)
    os.kill(next_relay, signal.SIGTERM)
    _helper(vpn, "retrying")


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
def test_fresh_start_replaces_this_clients_previous_helper(vpn, state, calls):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    first = _record(vpn)
    helper = _helper(vpn)
    _make_helper_retry(vpn, helper, first["request"])

    with _second_client(vpn, state) as second:
        _success(second.invoke("down"), "Stopped 'vpn'.")
        assert answer._process_start(helper[0]) == helper[1]
        _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
        current = _helper(vpn)
        request = _record(vpn)["request"]
        assert current != helper and request != first["request"]
        assert answer._process_start(helper[0]) is None
        _relay(current[0], request)
        _trigger(vpn)
        assert _answers(calls, 6)[-1]["args"] == ["password", "matched"]


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
def test_no_input_replacement_waits_for_slow_ssh_checks(vpn, monkeypatch, calls):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    current = _record(vpn)["request"]
    answer.stop_helper(vpn.holder, _NAME, vpn.env)

    # A previous request's delayed helper registers and retries its lost session.
    with monkeypatch.context() as patch:
        _helper_script(patch, "answer._one_relay = lambda *args: 1")
        _launch(vpn, "a" * 24)
    stale = _helper(vpn, "retrying")

    # Both SSH configuration queries finish on time but together take over 5s.
    config = paths.ssh_config_path(vpn.env)
    config.write_text(
        'Match host vm exec "/bin/sleep 3"\n    ServerAliveInterval 15\n',
        encoding="utf-8",
    )
    _launch(vpn, current, no_input=True)
    assert _helper(vpn)[2] == current
    assert answer._process_start(stale[0]) is None
    _trigger(vpn)
    assert _answers(calls, 4, timeout=7)[-1]["args"] == ["password", "matched"]


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
@pytest.mark.parametrize("command", ["report", "credentials"])
def test_no_input_checks_shared_replacement_report(vpn, state, calls, command):
    config = paths.ssh_config_path(vpn.env)
    pattern = "* agent report" if command == "report" else "* agent credentials *"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        f'Match host vm command "{pattern}"\n    ControlMaster autoask\n'
        "Host vm\n    ControlMaster auto\n",
        encoding="utf-8",
    )
    probe = subprocess.run(
        [state.load()["real_ssh"], "-G", "-F", str(config), "test@vm"],
        capture_output=True,
        text=True,
        env=vpn.env,
        timeout=5,
        check=False,
    )
    if "unsupported match attribute command" in probe.stderr.lower():
        pytest.skip("ssh lacks Match command")
    assert probe.returncode == 0, probe.stderr

    _command(vpn, null_input=True)
    result = _without_input(vpn.env, "tunnel", "up", _NAME)
    _success(result, "Tunnel 'vpn' is up.")
    assert json.loads(result.stdout)["ok"]
    first = _record(vpn)
    helper = _helper(vpn)

    if command == "credentials":
        _trigger(vpn)
        assert _answers(calls, 4)[-1]["args"] == ["password", "matched"]
        observed = [
            args for args, verb in _ssh_sessions(calls) if verb == "credentials"
        ]
        assert observed
        for args in observed:
            assert {
                "-T",
                "ControlMaster=no",
                "ControlPath=none",
                "BatchMode=yes",
                "ConnectTimeout=10",
                "ServerAliveInterval=10",
                "ServerAliveCountMax=3",
            } <= set(args)
            assert "-n" not in args
        assert (vpn.home / "password-count").read_text().splitlines() == ["called"] * 2
        _assert_private(vpn, calls, _PASSWORD)
        return

    result = _without_input(vpn.env, "tunnel", "up", _NAME)
    _single_problem(result, "no-input-confirm")
    _make_helper_retry(vpn, helper, first["request"])
    with _second_client(vpn, state) as second:
        _success(second.invoke("down"), "Stopped 'vpn'.")

    previous = len(_ssh_sessions(calls))
    result = _without_input(vpn.env, "tunnel", "up", _NAME)
    _single_problem(result, "no-input-confirm")
    shared = [
        verb for _, verb in _ssh_sessions(calls)[previous:] if verb != "credentials"
    ]
    assert shared == ["hello", "request"]

    # An incumbent can also appear after the client's preflight.
    previous = len(_ssh_sessions(calls))
    with pytest.raises(ActionFailed, match="Could not start password helper"):
        _launch(vpn, "e" * 24, no_input=True)
    assert all(verb == "credentials" for _, verb in _ssh_sessions(calls)[previous:])
    assert answer.helper_snapshot(vpn.holder, _NAME, vpn.env)[0] == helper
    assert _record(vpn) is None


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
def test_other_client_stop_ends_waiting_relay_and_helper(vpn, state):
    _codes(vpn, state)
    with _second_client(vpn, state) as second:
        _success(_with_code(vpn, _CODE1), "Tunnel 'vpn' is up.")
        _trigger(vpn)
        old = _helper(vpn, "waiting for a code")
        relay = _relay(old[0], _record(vpn)["request"])
        _success(second.invoke("down"), "Stopped 'vpn'.")
        wait_for(lambda: answer._process_start(old[0]) is None, timeout=3)
        assert answer._process_start(relay) is None


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
@pytest.mark.parametrize("first_relay_started", [False, True])
def test_restart_cannot_get_a_previous_requests_answer(
    vpn, state, calls, first_relay_started
):
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    first = _record(vpn)
    prior = _helper(vpn)
    first_config = load_config(vpn.config, env=vpn.env)
    if first_relay_started:
        _relay(prior[0], first["request"])
        os.kill(prior[0], signal.SIGSTOP)
    else:
        answer.stop_helper(vpn.holder, _NAME, vpn.env)
    newer_password = "new-fixture-password-068"
    try:
        with _second_client(vpn, state) as second:
            _success(second.invoke("down"), "Stopped 'vpn'.")
            reply(state, username=_USERNAME, password=newer_password)
            _success(
                _terminal(
                    second.env,
                    ("tunnel", "up", _NAME),
                    [("Password for vpn:", newer_password)],
                ),
                "Tunnel 'vpn' is up.",
            )
            new_record = _record(vpn)
            assert new_record["request"] != first["request"]
            next_helper = _helper(second)
            _relay(next_helper[0], new_record["request"])
            if first_relay_started:
                os.kill(prior[0], signal.SIGCONT)
            else:
                answer.start_helper(
                    first_config,
                    vpn.holder,
                    _NAME,
                    credentials.Credentials(_USERNAME, None, None, None),
                    first["request"],
                    vpn.env,
                )
            _trigger(vpn)
            assert _answers(calls, 6)[-1]["args"] == ["password", "matched"]
            wait_for(
                lambda: answer.helper_state(vpn.holder, _NAME, vpn.env) is None,
                timeout=8,
            )
            assert all(call["args"][1] == "matched" for call in _management(calls)[2:])
    finally:
        if first_relay_started:
            with suppress(ProcessLookupError):
                os.kill(prior[0], signal.SIGCONT)


@pytest.mark.parametrize("vpn", ["ssh"], indirect=True)
def test_queued_suspended_client_does_not_keep_question_from_new_code(
    vpn, state, calls
):
    passwords = _codes(vpn, state)
    with _second_client(vpn, state) as second:
        _success(_with_code(vpn, _CODE1), "Tunnel 'vpn' is up.")
        first = _helper(vpn)
        request = _record(vpn)["request"]
        _relay(first[0], request)
        _trigger(vpn)
        _helper(vpn, "waiting for a code")
        _success(
            _terminal(
                second.env, ("tunnel", "up", _NAME), [("Password for vpn:", _PASSWORD)]
            ),
            "Password helper started for 'vpn'.",
        )
        other = _helper(second)
        _relay(other[0], request)
        os.kill(other[0], signal.SIGSTOP)
        try:
            _success(_with_code(vpn, _CODE2), "Password helper started for 'vpn'.")
            matched = _answers(calls, 4, timeout=15)
            assert matched[-1]["stdin"] == f'password "Auth" "{passwords[1]}"'
        finally:
            with suppress(ProcessLookupError):
                os.kill(other[0], signal.SIGCONT)


@pytest.mark.netns
@pytest.mark.openvpn
@pytest.mark.parametrize("challenge", [False, True])
def test_real_namespace_renegotiation(th_env, state, challenge):
    env, home = th_env
    env["TUNNELHOLDER_TEST_NETNS"] = "real"
    env["XDG_STATE_HOME"] = str(home / "s")
    env.pop("TUNNELHOLDER_TEST_WAIT")
    wrapper = home / "bin/openvpn"
    wrapper.write_text(
        f'#!/bin/sh\nexec {shlex.quote(openvpn_program())} "$@"\n', encoding="utf-8"
    )
    wrapper.chmod(0o700)
    state.update(lambda data: data.update(fixture_password=_PASSWORD))
    profile = home / "profile.ovpn"
    target = DESTINATIONS[1]
    passwords = (
        [ovpn.compose_password(_PASSWORD, code, "scrv1") for code in (_CODE1, _CODE2)]
        if challenge
        else [_PASSWORD]
    )
    fixture = SimpleNamespace(holder="local", home=home, env=env, holder_env=env)
    members = []
    with openvpn_server(
        home, username=_USERNAME, passwords=passwords, reneg_sec=20
    ) as server:
        profile.write_text(server.profile() + (_CHALLENGE if challenge else ""))
        configure_namespace(
            home, env, "local", profile, (target,), port=DESTINATION_PORT
        )
        try:
            started = (
                _with_code(fixture, _CODE1)
                if challenge
                else _invoke(env, "tunnel", "up", _NAME)
            )
            _success(started, "Tunnel 'vpn' is up.")
            record = _record(fixture)
            helper = _helper(fixture)
            relay = _relay(helper[0], record["request"])
            members.extend((record["pid"], record["helper"]["pid"], helper[0], relay))

            if challenge:
                wait_for(
                    lambda: (
                        answer.helper_state("local", _NAME, env) == "waiting for a code"
                    ),
                    timeout=30,
                    description="real renegotiation waiting for a code",
                )
                assert server.auth_results == [True]
                _success(
                    _with_code(fixture, _CODE2), "Password helper started for 'vpn'."
                )
                helper = _helper(fixture)
                members.append(helper[0])
            wait_for(lambda: server.auth_results == [True, True], timeout=30)

            result = _invoke(
                env,
                "agent",
                "relay",
                _NAME,
                target,
                str(DESTINATION_PORT),
                "--holder",
                "local",
            )
            assert (
                result.returncode == 0
                and result.stdout.encode().strip() == BANNER.strip()
            )
            current = _relay(helper[0], record["request"], other_than=relay)
            members.append(current)
            assert answer._process_start(relay) is None
            for pid in (record["pid"], current):
                process = SimpleNamespace(
                    pid=pid,
                    alive=lambda pid=pid: answer._process_start(pid) is not None,
                )
                assert not _password_resident(process, _PASSWORD)
        finally:
            if _record(fixture) is not None:
                _success(_invoke(env, "tunnel", "down", _NAME), "Stopped 'vpn'.")
        wait_for(lambda: all(answer._process_start(pid) is None for pid in members))
