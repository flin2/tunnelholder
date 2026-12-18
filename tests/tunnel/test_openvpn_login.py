"""Exercise OpenVPN login without contacting a server."""

import errno
import hashlib
import json
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
from pathlib import Path
from textwrap import dedent
from types import SimpleNamespace

import pytest
from test_no_input import _single_problem

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.config.model import Tunnel
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface
from tunnelholder.tunnel import credentials, handoff, login, ovpn

_PROFILE = "client\nremote 203.0.113.31 1194 udp\n"
_USERNAME = "fixture-openvpn-user"
_PASSWORD = "fixture-openvpn-password"
_CODE = "fixture-code"
_IGNORED = "fixture-ignored-command-output"
_STANDINS = str(Path(__file__).resolve().parents[1] / "standins")


@pytest.fixture(params=["lab", "office"])
def setup(request, th_env, loopback_holder):
    env, home = th_env
    holder = request.param
    remote = loopback_holder("vm", short_state=True) if holder == "office" else home
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    profile = home / "client.ovpn"
    profile.write_text(_PROFILE, encoding="utf-8")
    env.update(TUNNELHOLDER_TEST_START="start-tunnel", TUNNELHOLDER_TEST_WAIT="10")
    env["XDG_STATE_HOME"] = str(home / "s")
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    remote_env = {
        **env,
        "HOME": str(remote),
        "XDG_RUNTIME_DIR": str(remote / "run"),
        "XDG_STATE_HOME": str(remote / "s"),
    }
    setup = SimpleNamespace(
        env=env,
        home=home,
        holder=holder,
        remote=remote,
        remote_env=remote_env,
        config=config,
        profile=profile,
        requests=paths.runtime_dir(remote_env) / "requests",
    )
    _configure(setup)
    return setup


def _configure(setup, fields=""):
    setup.config.write_text(
        f"""
default_holder = "{setup.holder}"

[holder.lab]
kind = "local"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[tunnel.campus]
kind = "openvpn"
config = {json.dumps(str(setup.profile))}
extra_hosts = ["192.0.2.8"]
{fields}
""",
        encoding="utf-8",
    )


def _script(home, name, body):
    program = home / "bin" / name
    program.write_text(f"#!{sys.executable}\n" + dedent(body), encoding="utf-8")
    program.chmod(0o700)


def _password_command(
    setup, state, output, *, status=0, tty=False, null_input=False, delay=0
):
    state.update(lambda data: data.update(password_fixture=output))
    _script(
        setup.home,
        "password-fixture",
        f"""
        import json, os, sys, time
        from pathlib import Path

        sys.path.insert(0, {_STANDINS!r})
        from driver import State

        state = State(Path.home())
        state.record("password-fixture", sys.argv[1:])
        assert sys.argv[1:] == ["literal ; argument"]
        request, = Path({str(setup.requests)!r}).glob("*.json")
        assert json.loads(request.read_bytes())["progress"] is None
        if {tty!r}:
            assert sys.stdin.isatty() and sys.stderr.isatty()
        if {null_input!r}:
            assert os.path.samestat(os.fstat(0), os.stat(os.devnull))
            assert sys.stdin.buffer.read() == b""
        time.sleep({delay})
        sys.stdout.write(state.load()["password_fixture"])
        sys.exit({status})
        """,
    )
    return 'password_command = ["password-fixture", "literal ; argument"]'


def _start_stub(setup, *, profile=_PROFILE, username, password, choice):
    raw = json.dumps(
        dict(profile=profile, username=username, password=password),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    _script(
        setup.remote,
        "start-tunnel",
        f"""
        import hashlib, json, os, sys
        from pathlib import Path

        assert sys.argv[1:] == ["campus"]
        raw = sys.stdin.buffer.read()
        assert hashlib.sha256(raw).hexdigest() == {hashlib.sha256(raw).hexdigest()!r}
        values = json.loads(raw)
        for key in ("username", "password"):
            value = values[key]
            if value:
                assert all(value not in arg for arg in sys.argv)
                assert all(value not in item for item in os.environ.values())
        request, = Path({str(setup.requests)!r}).glob("*.json")
        record = json.loads(request.read_bytes())
        assert record["progress"] == "sudo-passed"
        definition = record["body"]["tunnel"]
        assert definition["user"] is None
        assert definition["credentials"] == {choice!r}
        assert definition["remotes"] == [["203.0.113.31", 1194, "udp"]]
        assert "config" not in definition and "password_command" not in definition
        Path.home().joinpath("start-verdict").write_text("matched")
        """,
    )


def _assert_private(setup, calls, secrets, *, configured_username=False):
    for call in calls():
        for arg in call["args"]:
            assert all(secret not in arg for secret in secrets)
    for path in setup.home.rglob("*"):
        if path.is_file() and path.name not in {"state.json", "calls.jsonl"}:
            raw = path.read_bytes()
            for secret in secrets:
                if configured_username and path == setup.config and secret == _USERNAME:
                    continue
                assert secret.encode() not in raw


@pytest.mark.parametrize("choice", ["client", "holder", None])
def test_configured_credentials_and_certificate_only(
    setup, run_th, state, calls, choice
):
    command = _password_command(setup, state, f"{_PASSWORD}\n{_IGNORED}\n")
    holder_choice = 'credentials = "holder"\n' if choice == "holder" else ""
    _configure(setup, f'user = "{_USERNAME}"\n{holder_choice}{command}')
    if choice is not None:
        setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    _start_stub(
        setup,
        username=_USERNAME if choice else None,
        password=_PASSWORD if choice else None,
        choice=choice,
    )
    result = run_th("tunnel", "up", "campus")
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    assert "Username for" not in shown and "Password for" not in shown
    assert (setup.remote / "start-verdict").read_text() == "matched"
    commands = [call["program"] for call in calls()]
    if choice is None:
        assert "password-fixture" not in commands
    else:
        assert commands.index("password-fixture") < commands.index("sudo")
    _assert_private(
        setup, calls, (_PASSWORD, _IGNORED, _USERNAME), configured_username=True
    )


def _terminal_read(fd, deadline):
    if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
        pytest.fail("Timed out reading the OpenVPN test terminal.")
    try:
        return os.read(fd, 65536)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
        return b""


def _without_input(env, *args):
    """Run with a terminal on stdin and verify its queued line survives."""
    argv = [sys.executable, "-m", "tunnelholder", *args, "--no-input", "--json"]
    master, slave = pty.openpty()
    canary = b"unread terminal line\n"
    try:
        os.write(master, canary)
        result = subprocess.run(
            argv,
            env=env,
            stdin=slave,
            capture_output=True,
            text=True,
            start_new_session=True,
            timeout=15,
            check=False,
        )
        assert select.select([slave], [], [], 0)[0], (result.stdout, result.stderr)
        assert os.read(slave, len(canary)) == canary
        assert len(result.stdout.splitlines()) == 1, (result.stdout, result.stderr)
        return result
    finally:
        os.close(slave)
        os.close(master)


@pytest.mark.parametrize(("form", "echo"), [("scrv1", False), ("concat", True)])
def test_prompts_before_the_start_terminal(setup, state, calls, form, echo):
    setup.profile.write_text(
        _PROFILE
        + f'auth-user-pass\nstatic-challenge "One-time code:" {int(echo)} {form}\n',
        encoding="utf-8",
    )
    password = "SCRV1:Zml4dHVyZS1vcGVudnBuLXBhc3N3b3Jk:Zml4dHVyZS1jb2Rl"
    _start_stub(
        setup,
        username=_USERNAME,
        password=_PASSWORD + _CODE if form == "concat" else password,
        choice="client",
    )
    state.update(
        lambda data: data["replies"].update(
            {
                "sudo -v": {
                    "stderr": "Holder sudo prompt\n",
                }
            }
        )
    )
    master, slave = pty.openpty()
    child = None
    shown = b""
    try:
        child = subprocess.Popen(
            [sys.executable, "-m", "tunnelholder", "tunnel", "up", "campus"],
            env=setup.env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        )
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 10
        for prompt, answer, expected_echo in (
            (b"Username for campus: ", _USERNAME, True),
            (b"Password for campus: ", "", False),
            (b"Password for campus: ", _PASSWORD, False),
            (b"One-time code: ", _CODE, echo),
        ):
            output = b""
            while prompt not in output:
                chunk = _terminal_read(master, deadline)
                assert chunk, shown + output
                output += chunk
            shown += output
            (request,) = setup.requests.glob("*.json")
            assert json.loads(request.read_bytes())["progress"] is None
            assert all(call["program"] != "sudo" for call in calls())
            assert bool(termios.tcgetattr(master)[3] & termios.ECHO) is expected_echo
            os.write(master, answer.encode() + b"\n")
        while chunk := _terminal_read(master, deadline):
            shown += chunk
        assert child.wait(timeout=2) == 0, shown
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait()
        if slave is not None:
            os.close(slave)
        os.close(master)
    assert shown.index(b"One-time code: ") < shown.index(b"Holder sudo prompt")
    assert _PASSWORD.encode() not in shown
    assert (_CODE.encode() in shown) is echo
    assert (setup.remote / "start-verdict").read_text() == "matched"
    _assert_private(setup, calls, (_USERNAME, _PASSWORD, _CODE, password))


@pytest.mark.parametrize(
    "action", ["terminate", "redirected", "ctrl-c", "bad-encoding", "bad-utf8"]
)
def test_interrupted_unlock_on_controlling_terminal(setup, calls, action):
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    fields = f'user = "{_USERNAME}"'
    prompt = b"Password for campus: "
    if action.startswith("bad-"):
        setup.env.update(
            PYTHONUTF8="0" if action == "bad-encoding" else "1",
            PYTHONCOERCECLOCALE="0",
        )
    else:
        _script(
            setup.home,
            "unlock",
            """
            import subprocess, sys
            code = "import getpass; print(getpass.getpass('Unlock: '))"
            sys.exit(subprocess.call([sys.executable, "-c", code]))
            """,
        )
        fields += '\npassword_command = ["unlock"]'
        prompt = b"Unlock: "
    _configure(setup, fields)

    # Keep a shell-like session leader alive while the CLI owns the terminal.
    shell = """
import fcntl, os, signal, subprocess, sys, termios
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
cli = subprocess.Popen(
    [sys.executable, "-m", "tunnelholder", "tunnel", "up", "campus"],
    stdin=subprocess.DEVNULL if sys.argv[1] == "redirected" else None,
    process_group=0,
)
os.close(2)
os.tcsetpgrp(0, cli.pid)
print(cli.pid, flush=True)
status = cli.wait(timeout=10)
print(status, os.tcgetpgrp(0), flush=True)
signal.pause()  # Keep the controlling terminal until checked.
"""
    master, slave = pty.openpty()
    try:
        saved = termios.tcgetattr(slave)
        parent = subprocess.Popen(
            [sys.executable, "-c", shell, action],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=setup.env,
        )
        with parent:
            try:
                deadline = time.monotonic() + 10
                pid = int(parent.stdout.readline())
                shown = b""
                while prompt not in shown:
                    shown += _terminal_read(master, deadline)
                assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
                if action in {"terminate", "redirected"}:
                    os.kill(pid, signal.SIGTERM)
                elif action == "ctrl-c":
                    os.write(master, b"\x03")
                else:
                    value = "é".encode() if action == "bad-encoding" else b"\xff"
                    os.write(master, value + b"\n")
                assert select.select([parent.stdout], [], [], 10)[0]
                status, foreground = map(int, parent.stdout.readline().split())
                assert status == (2 if action.startswith("bad-") else 1)
                assert foreground == pid
                assert termios.tcgetattr(slave) == saved
                # A surviving reader would still have the CLI's stderr pipe open.
                while chunk := _terminal_read(parent.stderr.fileno(), deadline):
                    shown += chunk
                if action.startswith("bad-"):
                    assert b"Traceback" not in shown and b"0x" not in shown
                assert all(call["program"] != "sudo" for call in calls())
            finally:
                parent.kill()
    finally:
        os.close(slave)
        os.close(master)


def test_password_command_inherits_the_terminal(setup, run_th, state):
    command = _password_command(setup, state, _PASSWORD + "\n", tty=True)
    _configure(setup, command)
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    _start_stub(setup, username=_USERNAME, password=_PASSWORD, choice="client")
    result = run_th("tunnel", "up", "campus", tty=True, input=_USERNAME + "\n")
    assert result.returncode == 0, result.stdout
    assert "Username for campus:" in result.stdout
    assert _PASSWORD not in result.stdout
    assert (setup.remote / "start-verdict").read_text() == "matched"


@pytest.mark.parametrize("command", [None, ("password-fixture",)])
def test_start_credentials_keep_only_the_typed_raw_password(monkeypatch, command):
    tunnel = Tunnel("openvpn", user=_USERNAME, password_command=command)
    challenge = ("One-time code:", False, "concat")
    answers = iter([_CODE] if command else [_PASSWORD, _CODE])
    monkeypatch.setattr(credentials, "_prompt", lambda *args, **kwargs: next(answers))
    monkeypatch.setattr(
        credentials, "run_password_command", lambda *args, **kwargs: _PASSWORD
    )
    collected, password = credentials.collect("campus", tunnel, challenge, env={})
    assert collected.username == _USERNAME
    assert collected.password == (None if command else _PASSWORD)
    assert collected.challenge == challenge and collected.code == _CODE
    assert password == _PASSWORD + _CODE


@pytest.mark.parametrize(
    ("status", "output", "reason"),
    [
        (9, _IGNORED, "exited with status 9"),
        (0, "\n" + _IGNORED, "printed no password"),
    ],
)
def test_password_command_failure_is_private(
    setup, run_th, state, calls, status, output, reason
):
    command = _password_command(setup, state, output, status=status)
    _configure(setup, f'user = "{_USERNAME}"\n{command}')
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    result = run_th("tunnel", "up", "campus", input="")
    assert result.returncode == 1
    assert reason in result.stderr
    assert _IGNORED not in result.stdout + result.stderr
    assert all(call["program"] != "sudo" for call in calls())


@pytest.mark.parametrize("field", ["username", "password", "one-time code"])
def test_no_terminal_for_a_needed_prompt(setup, run_th, state, calls, field):
    text = _PROFILE + "auth-user-pass\n"
    fields = "" if field == "username" else f'user = "{_USERNAME}"\n'
    if field == "one-time code":
        fields += _password_command(setup, state, _PASSWORD + "\n")
        text += 'static-challenge "One-time code:" 0\n'
    _configure(setup, fields)
    setup.profile.write_text(text, encoding="utf-8")
    result = run_th("tunnel", "up", "campus", input="")
    assert result.returncode == 1
    assert f"needs a {field}, and standard input is not a terminal" in result.stderr
    assert (
        "Run the same th tunnel up command in a terminal. "
        "For a profile without a one-time code, you can also set user "
        "and password_command." in result.stderr
    )
    assert all(call["program"] != "sudo" for call in calls())


@pytest.mark.parametrize(
    ("field", "form", "echo"),
    [
        ("username", None, None),
        ("password", None, None),
        ("one-time code", "scrv1", 0),
        ("one-time code", "scrv1", 1),
        ("one-time code", "concat", 0),
        ("one-time code", "concat", 1),
    ],
)
def test_no_input_refuses_openvpn_prompts(setup, state, calls, field, form, echo):
    text = _PROFILE + "auth-user-pass\n"
    fields = "" if field == "username" else f'user = "{_USERNAME}"\n'
    if form is not None:
        fields += _password_command(setup, state, _PASSWORD + "\n")
        text += f'static-challenge "One-time code:" {echo} {form}\n'
    _configure(setup, fields)
    setup.profile.write_text(text, encoding="utf-8")

    result = _without_input(setup.env, "tunnel", "up", "campus")
    problem = _single_problem(result, "no-terminal")
    assert f"needs a {field}" in problem["message"]
    assert "--no-input" in problem["message"] and problem["fix"]
    assert all(
        prompt not in result.stderr
        for prompt in ("Username for", "Password for", "One-time code:")
    )
    assert all(
        call["program"] not in {"password-fixture", "sudo"}
        and "agent start " not in " ".join(call["args"])
        for call in calls()
    )


@pytest.mark.parametrize("renew", [False, True])
def test_no_input_password_command_feeds_start(setup, state, calls, renew):
    if renew:
        setup.env["TUNNELHOLDER_TEST_WAIT"] = "1.5"
    command = _password_command(
        setup,
        state,
        f"{_PASSWORD}\n{_IGNORED}\n",
        null_input=True,
        delay=1.8 if renew else 0,
    )
    _configure(setup, f'user = "{_USERNAME}"\n{command}')
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    _start_stub(setup, username=_USERNAME, password=_PASSWORD, choice="client")

    result = _without_input(setup.env, "tunnel", "up", "campus")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["ok"]
    assert (setup.remote / "start-verdict").read_text() == "matched"
    shown = result.stdout + result.stderr
    assert all(value not in shown for value in (_PASSWORD, _IGNORED))
    assert [call["program"] for call in calls()].count("password-fixture") == 1
    _assert_private(setup, calls, (_PASSWORD, _IGNORED))


@pytest.mark.parametrize("code", ["openvpn-replace", "route-loop", None])
@pytest.mark.parametrize("renew", [False, True])
def test_preflight_and_running_stop_before_start(
    setup, monkeypatch, capsys, code, renew
):
    _configure(setup, 'password_command = ["unused-command"]')
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")

    def unexpected(*args, **kwargs):
        pytest.fail("The client attempted to obtain credentials or open a terminal.")

    collected = []
    if renew:
        setup.env["TUNNELHOLDER_TEST_WAIT"] = "0"

    def collect(*args, **kwargs):
        assert renew and not collected
        collected.append(True)
        return SimpleNamespace(username=_USERNAME), _PASSWORD

    def session(config, holder, verb, *, payload, env, read_only=False, no_input=False):
        if verb == "report":
            assert code is None and read_only and payload["tunnels"] == ["campus"]
            return 0, {"tunnels": []}
        assert verb == "request"
        assert payload["tunnel"]["credentials"] == "client"
        if renew and not collected:
            return 0, {"request": "0" * 24}
        if code is None:
            return 0, {"running": True}
        return 1, {"problems": [{"code": code, "message": "Refused.", "fix": None}]}

    monkeypatch.setattr(interface, "check_hello", lambda *args, **kwargs: None)
    monkeypatch.setattr(interface, "run_session", session)
    monkeypatch.setattr(credentials, "collect", collect)
    monkeypatch.setattr(handoff, "_terminal_session", unexpected)
    config = load_config(setup.config, env=setup.env)
    down = f"th tunnel down campus --on {setup.holder}"
    up = f"th tunnel up campus --on {setup.holder}"
    if code is None:
        assert (
            handoff.client_start(
                config, "campus", setup.holder, replace=False, env=setup.env
            )
            == 0
        )
        assert f"Run {down}, then {up}, to restart it." in capsys.readouterr().err
    else:
        with pytest.raises(ActionFailed) as failure:
            handoff.client_start(
                config, "campus", setup.holder, replace=True, env=setup.env
            )
        assert failure.value.problems[0].code == code
        if code == "openvpn-replace":
            assert failure.value.problems[0].fix == f"{down}, then {up}"


def test_private_client_diagnostics_and_status(setup, run_th, state, calls):
    _configure(setup, f'user = "{_USERNAME} "')
    result = run_th("config", "check")
    assert result.returncode == 2 and _USERNAME not in result.stderr
    assert "user" in result.stderr

    command = _password_command(setup, state, _PASSWORD + "\n")
    username = "x" * 128
    _configure(setup, f'user = "{username}"\n{command}')
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    result = run_th("tunnel", "up", "campus")
    assert result.returncode == 2
    assert "username exceeds 127 UTF-8 bytes" in result.stderr
    assert _PASSWORD not in result.stderr
    assert all(call["program"] != "sudo" for call in calls())


def test_slow_command_outlives_one_request(setup, run_th, state, calls):
    setup.env["TUNNELHOLDER_TEST_WAIT"] = "1.5"
    setup.profile.write_text(_PROFILE + "auth-user-pass\n", encoding="utf-8")
    command = _password_command(setup, state, _PASSWORD + "\n", delay=1.8)
    _configure(setup, f'user = "{_USERNAME}"\n{command}')
    _start_stub(setup, username=_USERNAME, password=_PASSWORD, choice="client")
    result = run_th("tunnel", "up", "campus")
    assert result.returncode == 0, result.stderr
    assert (setup.remote / "start-verdict").read_text() == "matched"
    assert [call["program"] for call in calls()].count("password-fixture") == 1


def test_config_check_reads_unused_profiles_but_down_and_status_do_not(
    setup, run_th, calls
):
    unused = setup.home / "unused.ovpn"
    unused.write_text(_PROFILE + "up example\n", encoding="utf-8")
    _configure(setup, f'[tunnel.unused]\nkind = "openvpn"\nconfig = "{unused}"')
    result = run_th("config", "check")
    assert result.returncode == 2 and str(unused) in result.stderr

    setup.profile.write_text(_PROFILE + "up example\n", encoding="utf-8")
    before = calls()
    result = run_th("tunnel", "up", "campus")
    assert result.returncode == 2
    assert str(setup.profile) in result.stderr
    assert calls() == before

    setup.profile.unlink()
    unused.unlink()
    assert run_th("status", "--json").returncode != 2
    assert run_th("tunnel", "down", "campus").returncode == 0


@pytest.mark.parametrize("key_lines", [3700, 4032])
def test_serialized_feed_limit_after_profile_expansion(setup, run_th, calls, key_lines):
    setup.profile.write_text(_PROFILE + "pkcs12 client.p12\nkey client.key\n")
    (setup.home / "client.p12").write_bytes(b"x" * (375 * 1024))
    (setup.home / "client.key").write_bytes((b"y" * 128 + b"\n") * key_lines)
    profile = ovpn.read_profile(setup.profile)
    assert 960 * 1024 < len(profile.text.encode("utf-8")) < login.MAX_OUTPUT_BYTES
    raw = json.dumps(dict(profile=profile.text, username=None, password=None)).encode()
    over_limit = len(raw) > login.MAX_OUTPUT_BYTES
    assert over_limit is (key_lines == 4032)
    if not over_limit:
        _start_stub(
            setup, profile=profile.text, username=None, password=None, choice=None
        )
    result = run_th("tunnel", "up", "campus")
    if over_limit:
        assert result.returncode == 2
        assert "exceeds 1 MiB" in result.stderr
        assert all(call["program"] != "sudo" for call in calls())
    else:
        assert result.returncode == 0, result.stderr
        assert (setup.remote / "start-verdict").read_text() == "matched"


def test_holder_canonicalizes_the_profile():
    definition = {
        "kind": "openvpn",
        "credentials": None,
        "remotes": [["203.0.113.31", 1194, "udp"]],
    }
    raw = (
        json.dumps(
            dict(
                profile="# fixture\n  --client\n remote 203.0.113.31  1194 udp\n",
                username=None,
                password=None,
            )
        )
        + "\n"
    )
    result = login.parse(raw, definition)
    assert result.values == {"profile": _PROFILE, "username": None, "password": None}
    assert login.canonical(result).startswith(b'{"password":null,"profile":')


@pytest.mark.parametrize(
    ("update", "choice"),
    [
        ({"profile": _PROFILE + "up command\n"}, "client"),
        (
            {
                "profile": _PROFILE
                + f"<auth-user-pass>\n{_PASSWORD}\n</auth-user-pass>\n"
            },
            "client",
        ),
        ({"profile": _PROFILE + "ca file.pem\n"}, "client"),
        ({"profile": _PROFILE + _PASSWORD + "\n"}, "client"),
        ({"profile": "remote other.example.test\n"}, "client"),
        ({"username": None}, "client"),
        ({"username": None, "password": None}, "client"),
        ({}, None),
        ({"password": "é" * 64}, "client"),
        ({"password": " \t</auth-user-pass>ignored"}, "client"),
        ({"password": "two\nlines"}, "client"),
        ({"password": ""}, "client"),
    ],
)
def test_holder_refuses_invalid_values_before_sudo_renewal(
    th_env, monkeypatch, update, choice
):
    values = {"profile": _PROFILE, "username": _USERNAME, "password": _PASSWORD}
    _invalid_feed(
        th_env, monkeypatch, json.dumps({**values, **update}).encode(), choice
    )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"profile":"remote 203.0.113.31","username":null}',
        b'{"profile":"remote 203.0.113.31","username":null,"password":null,'
        b'"password":null}',
        b'{"profile":"remote 203.0.113.31","username":null,"password":null,"extra":0}',
        b'{\n"profile":"remote 203.0.113.31","username":null,"password":null}',
        b"\xff",
        b" " * (login.MAX_OUTPUT_BYTES + 1),
    ],
    ids=["missing", "duplicate", "extra", "multiple-lines", "bad-utf8", "too-large"],
)
def test_holder_refuses_invalid_wire_format_before_sudo_renewal(
    th_env, monkeypatch, raw
):
    _invalid_feed(th_env, monkeypatch, raw, None)


def _invalid_feed(th_env, monkeypatch, raw, choice):
    env, _ = th_env
    body = {
        "mode": "system",
        "replace": False,
        "tunnel": {
            "kind": "openvpn",
            "name": "campus",
            "interface": "th-campus",
            "hosts": ["192.0.2.8"],
            "credentials": choice,
            "remotes": [["203.0.113.31", 1194, "udp"]],
        },
    }
    monkeypatch.setattr(interface, "load_request", lambda *args: body)
    monkeypatch.setattr(interface, "mark_request", lambda *args: None)
    monkeypatch.setattr(interface, "remove_request", lambda *args: None)
    monkeypatch.setattr(
        handoff, "_read_output", lambda fd, deadline, *, watch_hangup=False: raw
    )
    sudo = []
    monkeypatch.setattr(handoff, "_sudo", lambda args, env: sudo.append(args))
    with pytest.raises(ActionFailed) as result:
        handoff.holder_start("0" * 24, env)
    assert result.value.problems[0].code == "openvpn-config"
    assert _USERNAME not in str(result.value)
    assert _PASSWORD not in str(result.value)
    assert sudo == [["-v"]]
