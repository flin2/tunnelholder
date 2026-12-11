import json
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import zipapp
from dataclasses import replace
from pathlib import Path

import pytest
from standins.driver import install

import tunnelholder
from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.config.model import Tunnel
from tunnelholder.errors import ActionFailed, ConfigError
from tunnelholder.holder import interface
from tunnelholder.ssh.render import render, render_text, socket_id

_REPORT = {
    "tunnels": [],
    "routes": {
        "hosts": {"198.51.100.6": {"address": "198.51.100.6", "dev": None}},
        "default": [],
    },
    "probes": [{"host": "198.51.100.6", "port": 2222, "ok": False}],
    # The stand-in daemon answers with its default state and no peers.
    "tailnet": {
        "service": "running",
        "backend_state": "Stopped",
        "device": None,
        "paths": {"198.51.100.6": "unknown"},
    },
}
_PROGRAM_VERSIONS = {
    "python3": platform.python_version(),
    "openconnect": "9.12",
    "vpn-slice": "0.16.1",
    "dig": "9.18.1",
    "ip": "6.1.0",
    "sudo": None,
    "nft": "1.0.6",
    "tailscale": "1.2.3",
}
_MAX_NAME = "campus123456"
_REQUEST_ID = "f123456789abcdef01234567"


def _reported_programs(home, missing=None):
    return [
        {
            "name": name,
            "path": str(home / "bin" / name) if name != missing else None,
            "version": version if name != missing else None,
        }
        for name, version in _PROGRAM_VERSIONS.items()
    ]


@pytest.fixture
def config(th_env):
    env, home = th_env
    file = paths.config_path(env)
    file.parent.mkdir(parents=True)
    file.write_text(
        """
default_holder = "office"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[holder.lab]
kind = "local"

[holder.store]
kind = "lima"

[tunnel.campus123456]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["192.0.2.8", "198.51.100.6"]

[tunnel.tailnet]
kind = "tailscale"

[tunnel.empty]
kind = "globalprotect"
server = "vpn.example.edu"

[destination.cluster]
host = "198.51.100.6"
port = 2222
tunnel = "campus123456"
routes = ["office", "lab"]

[destination.store]
host = "store.example.org"
tunnel = "campus123456"
routes = ["store"]

[destination.direct]
host = "example.org"
tunnel = "campus123456"
routes = ["direct"]
""",
        encoding="utf-8",
    )
    return load_config(file, env=env)


def _ssh_config(config, env, user=""):
    """Write the generated stanzas where ssh -G reads them, after the user's own."""
    path = paths.ssh_config_path(env)
    path.parent.mkdir(exist_ok=True)
    path.write_text(user + render_text(config, env), encoding="utf-8")


def _report_payload(sections, context=None):
    return {
        "interface": 2,
        "sections": sections,
        "context": context,
        "tunnels": [_MAX_NAME] if context is None else [],
        "hosts": ["198.51.100.6"],
        "probes": [["198.51.100.6", 2222]],
    }


def test_definition(config):
    assert interface.build_definition(config, _MAX_NAME, "office") == {
        "name": _MAX_NAME,
        "kind": "anyconnect",
        "server": "vpn.example.edu",
        "user": None,
        "interface": f"th-{_MAX_NAME}",
        "client_version": None,
        "entry": None,
        "client_os": None,
        "legacy_tls": None,
        "device": None,
        "udp_port": None,
        "hosts": ["198.51.100.6", "192.0.2.8"],
        "probes": [["198.51.100.6", 2222]],
    }
    with pytest.raises(ConfigError, match="routes no hosts") as failure:
        interface.build_definition(config, "empty", "office")
    assert failure.value.exit_code == 2


def test_globalprotect_definition_defaults(config):
    tunnel = Tunnel(kind="globalprotect", server="vpn.example.edu")
    config = replace(config, tunnels={_MAX_NAME: tunnel})
    definition = interface.build_definition(config, _MAX_NAME, "office")
    assert definition["entry"] == "portal"
    assert definition["client_os"] == "linux"
    assert definition["legacy_tls"] is False
    assert definition["interface"] == f"th-{_MAX_NAME}"


def test_tailscale_definition_defaults(config, monkeypatch):
    config = _namespace_holder(config, "office")
    monkeypatch.setattr(interface.socket, "gethostname", lambda: "Desk_Top.example.org")
    payload = interface.request_payload(config, "tailnet", "office", replace=True)
    assert payload == {
        "interface": 2,
        "client": "desk-top",
        "replace": True,
        "mode": "system",
        "tunnel": {
            "name": "tailnet",
            "kind": "tailscale",
            "server": None,
            "user": None,
            "interface": None,
            "client_version": None,
            "entry": None,
            "client_os": None,
            "legacy_tls": None,
            "device": "desk-top-office",
            "udp_port": 41641,
            "hosts": [],
            "probes": [],
        },
    }


def _namespace_holder(config, name):
    holder = replace(config.holders[name], vpn_mode="namespace")
    return replace(config, holders={**config.holders, name: holder})


def test_lima_request_mode(config):
    assert config.holders["store"].vpn_mode is None
    assert interface.holder_mode(config.holders["store"]) == "system"
    assert (
        interface.request_payload(config, _MAX_NAME, "store", replace=False)["mode"]
        == "system"
    )


def test_round_trips(th_env, config, loopback_holder, calls):
    env, home = th_env
    remote = loopback_holder("vm")
    request = interface.request_payload(config, _MAX_NAME, "office", replace=False)
    assert request["mode"] == "system"
    hello = {
        "interface": 2,
        "version": __version__,
        "python": platform.python_version(),
        "system": {"platform": platform.system(), "id": None, "id_like": []},
    }
    ids = []
    for holder, holder_home in [("office", remote), ("lab", home)]:
        assert interface.check_hello(config, holder, env=env) == hello
        code, reply = interface.run_session(
            config, holder, "request", payload=request, env=env
        )
        assert code == 0
        request_id = reply["request"]
        assert len(request_id) == 24
        assert reply == {
            "interface": 2,
            "request": request_id,
            "problems": [],
            "running": False,
        }
        ids.append(request_id)
        directory = holder_home / "run/tunnelholder/requests"
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        file = directory / f"{request_id}.json"
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
        assert json.loads(file.read_text(encoding="utf-8"))["body"] == request
        expected = {**_REPORT, "programs": _reported_programs(holder_home)}
        for sections in ([section] for section in expected):
            code, reply = interface.run_session(
                config, holder, "report", payload=_report_payload(sections), env=env
            )
            assert code == 0
            assert reply == {section: expected[section] for section in sections}
        assert interface.run_session(
            config, holder, "report", payload=_report_payload(list(expected)), env=env
        ) == (0, expected)
    assert len(set(ids)) == 2
    ssh_calls = [
        call["args"]
        for call in calls()
        if call["program"] == "ssh" and "-G" not in call["args"]
    ]
    assert len(ssh_calls) == 8
    for args in ssh_calls:
        assert args[:2] == ["-F", os.devnull]
        assert "-T" in args and "-t" not in args
        assert "ControlMaster=auto" in args
        assert "ControlPersist=60" in args
        sock = paths.ssh_control_dir(env) / socket_id(["alice@vm"])
        assert f'ControlPath="{sock}"' in args
    assert stat.S_IMODE(sock.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize(
    "holder",
    [
        "office",
        pytest.param(
            "lab",
            marks=pytest.mark.skipif(
                not sys.platform.startswith("linux"),
                reason="a local namespace-mode holder needs a Linux client",
            ),
        ),
    ],
)
def test_namespace_request_round_trips(th_env, config, loopback_holder, calls, holder):
    env, home = th_env
    holder_home = loopback_holder("vm") if holder == "office" else home
    config = _namespace_holder(config, holder)
    request = interface.request_payload(config, _MAX_NAME, holder, replace=False)
    assert request["mode"] == "namespace"
    code, reply = interface.run_session(
        config, holder, "request", payload=request, env=env
    )
    assert code == 0
    request_id = reply["request"]
    assert len(request_id) == 24
    assert reply == {
        "interface": 2,
        "request": request_id,
        "problems": [],
        "running": False,
    }
    file = holder_home / "run/tunnelholder/requests" / f"{request_id}.json"
    assert json.loads(file.read_text(encoding="utf-8"))["body"] == request
    assert all(call["program"] != "sudo" for call in calls())


@pytest.mark.parametrize(
    "installed, expected", [(False, "holder-missing"), (True, "holder-version")]
)
def test_check_hello_refusal(
    th_env, config, loopback_holder, calls, installed, expected
):
    env, _ = th_env
    home = loopback_holder("vm", installed=installed)
    if installed:
        (home / ".local/bin/tunnelholder").write_text(
            "#!/bin/sh\nprintf '%s\\n' '{\"interface\": 1}'\n", encoding="utf-8"
        )
    with pytest.raises(ActionFailed) as failure:
        interface.check_hello(config, "office", env=env)
    assert failure.value.exit_code == 1
    (problem,) = failure.value.problems
    assert (problem.code, problem.fix) == (expected, "th holder provision office")
    if installed:
        assert "does not speak interface 2. It reports interface 1." in problem.message
    assert [call["program"] for call in calls()] == ["ssh", "ssh"]


@pytest.mark.parametrize(
    "field, value",
    [
        ("name", "Campus"),
        ("kind", ["anyconnect"]),
        ("hosts", ["-option"]),
        ("probes", [["example.org", True]]),
        ("interface", "-option"),
        ("interface", None),
        ("server", "https://vpn.example.edu:65536/path"),
        ("user", "alice"),
        ("hosts", []),
    ],
)
def test_invalid_definition(run_th, th_env, config, field, value):
    env, _ = th_env
    data = interface.request_payload(config, _MAX_NAME, "lab", replace=False)
    data["tunnel"][field] = value
    result = run_th("agent", "request", input=json.dumps(data))
    assert result.returncode == 2
    assert json.loads(result.stdout)["problems"]
    assert not paths.runtime_dir(env).exists()


@pytest.mark.parametrize(
    "case",
    [
        "version-1",
        "version-1-shape",
        "unknown-key",
        "missing-mode",
        "unknown-mode",
        "namespace-tailnet",
    ],
)
def test_invalid_request(run_th, th_env, config, case):
    env, _ = th_env
    name = "tailnet" if case == "namespace-tailnet" else _MAX_NAME
    data = interface.request_payload(config, name, "office", replace=False)
    if case in {"version-1", "version-1-shape"}:
        data["interface"] = 1
        if case == "version-1-shape":
            del data["mode"]
    elif case == "unknown-key":
        data["extra"] = None
    elif case == "missing-mode":
        del data["mode"]
    else:
        data["mode"] = "other" if case == "unknown-mode" else "namespace"
    result = run_th("agent", "request", input=json.dumps(data))
    assert result.returncode == 2
    reply = json.loads(result.stdout)
    assert reply["interface"] == 2
    assert reply["problems"][0]["code"] == "invalid-agent-input"
    if case == "version-1":
        assert "must use interface version 2" in result.stderr
    assert not paths.runtime_dir(env).exists()


@pytest.mark.parametrize("section", ["tunnels", "tailnet", "programs", "namespace"])
def test_report_rejects_context_free_section_with_context(run_th, section):
    payload = _report_payload([section], context=_MAX_NAME)
    result = run_th("agent", "report", input=json.dumps(payload))
    assert result.returncode == 2
    assert json.loads(result.stdout) == {}
    assert "allows only routes and probes" in result.stderr


@pytest.mark.parametrize(
    "change",
    [
        {"context": "../campus"},
        {"context": 123},
        {"tunnels": None},
        {"tunnels": [_MAX_NAME]},
        {"interface": 1},
    ],
)
def test_report_rejects_invalid_context_request(run_th, change):
    payload = {**_report_payload(["routes"], context=_MAX_NAME), **change}
    result = run_th("agent", "report", input=json.dumps(payload))
    assert result.returncode == 2
    assert json.loads(result.stdout) == {}


@pytest.mark.parametrize(
    "raw", [" " * (1024 * 1024 + 1), "{} {}", "null", '{"interface":2,"interface":2}']
)
def test_invalid_json(run_th, th_env, raw):
    env, _ = th_env
    result = run_th("agent", "request", input=raw)
    assert result.returncode == 2
    assert json.loads(result.stdout)["problems"]
    assert not paths.runtime_dir(env).exists()


def test_invalid_names_and_id(run_th, th_env):
    env, _ = th_env
    result = run_th("agent", "ready", "g" + _REQUEST_ID[1:])
    assert result.returncode == 2
    assert json.loads(result.stdout)["ready"] is False
    payload = _report_payload(["tunnels"])
    payload["tunnels"] = ["../campus"]
    result = run_th("agent", "report", input=json.dumps(payload))
    assert result.returncode == 2
    assert json.loads(result.stdout) == {}
    assert not paths.runtime_dir(env).exists()


def test_unknown_and_expired_request(run_th, th_env, config):
    env, _ = th_env
    result = run_th("agent", "ready", _REQUEST_ID)
    assert result.returncode == 1
    assert json.loads(result.stdout)["ready"] is False
    payload = interface.request_payload(config, _MAX_NAME, "lab", replace=False)
    code, reply = interface.run_session(
        config,
        "lab",
        "request",
        payload=payload,
        env={**env, "TUNNELHOLDER_TEST_WAIT": "0"},
    )
    assert code == 0
    expired = reply["request"]
    with pytest.raises(ActionFailed, match="expired"):
        interface.load_request(expired, env)
    old = paths.runtime_dir(env) / "requests" / f"{expired}.json"
    assert old.is_file()
    code, reply = interface.run_session(
        config, "lab", "request", payload=payload, env=env
    )
    assert code == 0
    assert not old.exists()
    assert interface.load_request(reply["request"], env) == payload
    interface.remove_request(reply["request"], env)
    with pytest.raises(ActionFailed, match="Unknown"):
        interface.load_request(reply["request"], env)


@pytest.mark.parametrize("progress", ["sudo-passed", "ended", None])
def test_ready(th_env, config, loopback_holder, progress):
    env, _ = th_env
    remote = loopback_holder("vm")
    code, reply = interface.run_session(
        config,
        "office",
        "request",
        payload=interface.request_payload(config, _MAX_NAME, "office", replace=False),
        env=env,
    )
    assert code == 0
    request_id = reply["request"]
    if progress is None:
        code, reply = interface.run_session(
            config, "office", "ready", request_id, env=env
        )
    else:
        stub = (
            "import sys, time\n"
            "from tunnelholder.holder.interface import mark_request\n"
            "mark_request(sys.argv[1], 'started')\n"
            "time.sleep(0.25)\n"
            f"mark_request(sys.argv[1], {progress!r})\n"
        )
        (remote / ".local/bin/tunnelholder").write_text(
            '#!/bin/sh\nif [ "$2" = start ]; then\n'
            f'    exec {shlex.join([sys.executable, "-c", stub])} "$3"\n'
            f'fi\nexec {shlex.join([sys.executable, "-m", "tunnelholder"])} "$@"\n',
            encoding="utf-8",
        )
        argv = interface.session_args(config, "office", "start", request_id, env=env)
        with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL) as start:
            try:
                code, reply = interface.run_session(
                    config, "office", "ready", request_id, env=env
                )
                assert start.wait(timeout=5) == 0
            finally:
                if start.poll() is None:
                    start.kill()
    if progress == "sudo-passed":
        assert code == 0
        assert reply == {"interface": 2, "ready": True}
    else:
        assert code == 1
        assert reply["ready"] is False
        assert reply["problems"][0]["code"] in {
            "request-ended",
            "expired-request",
            "ready-timeout",
        }


def test_read_only(th_env, config, calls, loopback_holder):
    env, _ = th_env
    remote = loopback_holder("vm")
    (remote / "bin/openconnect").unlink()
    interface.check_hello(config, "office", read_only=True, env=env)
    assert interface.run_session(
        config,
        "office",
        "report",
        payload=_report_payload(["programs"]),
        read_only=True,
        env=env,
    ) == (0, {"programs": _reported_programs(remote, missing="openconnect")})
    assert not paths.ssh_control_dir(env).exists()
    for call in calls():
        if call["program"] == "ssh" and "-G" not in call["args"]:
            assert "ControlMaster=no" in call["args"]
            assert "ControlMaster=auto" not in call["args"]
            assert "ControlPersist=60" not in call["args"]
            sock = paths.ssh_control_dir(env) / socket_id(["alice@vm"])
            assert f'ControlPath="{sock}"' in call["args"]


def test_session_arguments(th_env, config, calls, loopback_holder):
    env, _ = th_env
    home = loopback_holder("vm")
    (home / ".local/bin/tunnelholder").write_text(
        '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$HOME/words"\n', encoding="utf-8"
    )
    sessions = []
    for verb, argument, kind in (
        ("hello", None, None),
        ("request", None, None),
        ("report", None, None),
        ("start", _REQUEST_ID, None),
        ("ready", _REQUEST_ID, None),
        ("feed", _REQUEST_ID, None),
        ("stop", _MAX_NAME, "anyconnect"),
    ):
        args = interface.session_args(
            config, "office", verb, argument, kind=kind, env=env
        )
        assert args[-2] == "alice@vm"
        assert ("-t" in args) == (verb in {"start", "stop"})
        assert ("-T" in args) == (verb not in {"start", "stop"})
        assert ("-n" in args) == (verb in {"hello", "ready"})
        subprocess.run(args, env=env, timeout=5, check=True)
        words = (home / "words").read_text(encoding="utf-8").splitlines()
        assert words == ["agent", verb, *(word for word in (argument, kind) if word)]
        sessions.append((verb, args[1:]))
    for verb, argument, kind in [
        ("stop", "campus;exit", "anyconnect"),
        ("stop", "campus", None),
        ("stop", "campus", "other"),
        ("start", _REQUEST_ID, "anyconnect"),
        ("start", _REQUEST_ID + "0", None),
        ("other", None, None),
    ]:
        with pytest.raises(ConfigError):
            interface.session_args(config, "office", verb, argument, kind=kind, env=env)
    log = calls()
    assert len(log) == 2 * len(sessions)
    for (verb, args), call in zip(sessions, log[1::2], strict=True):
        assert call["args"] == args
        assert ("-t" in call["args"]) == (verb in {"start", "stop"})
        assert "ControlMaster=auto" in call["args"]
    # Without a control path of its own, the Lima alias uses its generated socket.
    _ssh_config(config, env, "Host store\n    ControlPath none\n\n")
    args = interface.session_args(config, "store", "hello", env=env)
    expected = next(
        alias.socket_path for alias in render(config, env) if alias.name == "store"
    )
    assert f'ControlPath="{expected}"' in args


def test_stop_kind(run_th, calls):
    assert run_th("agent", "stop", "campus", "anyconnect").returncode == 0
    result = run_th("agent", "stop", "campus", "tailscale")
    assert result.returncode == 0, result.stderr
    assert [call["args"] for call in calls() if call["program"] == "tailscale"] == [
        ["down"]
    ]
    for words in (["campus", "other"], ["campus"]):
        assert run_th("agent", "stop", *words).returncode == 2


def _effective(state, args, env):
    """Evaluate generated session arguments with the real ssh and its -F file."""
    assert args[:2] == ["ssh", "-F"]
    result = subprocess.run(
        [state.load()["real_ssh"], "-G", *args[1:]],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines()


def test_existing_control_path(th_env, config, state):
    env, _ = th_env
    file = paths.ssh_config_path(env)
    file.parent.mkdir(parents=True)
    file.write_text("Host vm\n    ControlPath /example/connection\n", encoding="utf-8")
    for read_only, master, persist in [(False, "auto", "60"), (True, "false", "no")]:
        args = interface.session_args(
            config, "office", "hello", read_only=read_only, env=env
        )
        settings = _effective(state, args, env)
        assert f"controlmaster {master}" in settings
        assert f"controlpersist {persist}" in settings
        assert "controlpath /example/connection" in settings
    assert not paths.ssh_control_dir(env).exists()


def test_alias_remote_command(th_env, config, state):
    env, _ = th_env
    file = paths.ssh_config_path(env)
    file.parent.mkdir(parents=True)
    file.write_text("Host vm\n    RemoteCommand tmux attach\n", encoding="utf-8")
    for verb, argument in [("hello", None), ("start", _REQUEST_ID)]:
        args = interface.session_args(config, "office", verb, argument, env=env)
        assert "remotecommand tmux attach" not in _effective(state, args, env)


def test_control_path_quoting(th_env, config, state):
    env, home = th_env
    odd = home / "alice's"
    odd.mkdir()
    install(odd, state.root)
    env = {**env, "HOME": str(odd)}
    settings = _effective(
        state, interface.session_args(config, "office", "hello", env=env), env
    )
    sock = odd / ".ssh/tunnelholder/cm" / socket_id(["alice@vm"])
    assert f"controlpath {sock}" in settings


@pytest.mark.parametrize("shell", ["sh", "fish"])
def test_remote_command_line(th_env, config, shell):
    env, _ = th_env
    program = shutil.which(shell)
    if program is None:
        pytest.skip(f"{shell} is not installed")
    assert not set("\n'\\") & set(interface._LAUNCHER)
    line = interface.session_args(config, "office", "ready", _REQUEST_ID, env=env)[-1]
    assert "\n" not in line
    words = subprocess.run(
        [program, "-c", "printf '%s\\n' " + line],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    ).stdout.splitlines()
    launcher = ["exec", "/bin/sh", "-c", interface._LAUNCHER, "tunnelholder"]
    assert words == [*launcher, "agent", "ready", _REQUEST_ID]


_CLIENT = """
import sys
from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.holder import interface
config = load_config(paths.config_path())
print(interface.run_session(config, "office", *sys.argv[1:])[0])
print(sys.stdin.read())
"""
_HELLO = {"interface": 2, "version": "0", "python": "3", "system": {}}


def _fake_holder(home, replies, code=0):
    """Install a holder that reads its input and replies by verb, hello with 0."""
    cases = "".join(
        f"{verb}) printf '%s\\n' {shlex.quote(json.dumps(reply))}"
        f"; exit {0 if verb == 'hello' else code} ;;\n"
        for verb, reply in replies.items()
    )
    (home / ".local/bin/tunnelholder").write_text(
        f'#!/bin/sh\n/bin/cat >/dev/null\ncase "$2" in\n{cases}esac\n',
        encoding="utf-8",
    )


@pytest.mark.parametrize("verb, argument", [("hello", []), ("ready", [_REQUEST_ID])])
def test_no_input_sessions(th_env, config, loopback_holder, verb, argument):
    env, _ = th_env
    _fake_holder(
        loopback_holder("vm"),
        {"hello": _HELLO, "ready": {"interface": 2, "ready": True}},
    )
    result = subprocess.run(
        [sys.executable, "-c", _CLIENT, verb, *argument],
        env=env,
        input="X",
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.stdout == "0\nX\n", result.stderr


@pytest.mark.parametrize(
    "verb, reply, code, problem",
    [
        ("ready", {"interface": 1, "ready": True}, 0, "holder-version"),
        ("request", {"interface": 2, "request": "a" * 23}, 0, "holder-reply"),
        ("ready", {"interface": 2, "ready": True}, 1, "holder-reply"),
        ("report", {"routes": None, "probes": []}, 0, "holder-reply"),
    ],
)
def test_reply_checks(th_env, config, loopback_holder, verb, reply, code, problem):
    env, _ = th_env
    _fake_holder(loopback_holder("vm"), {"hello": _HELLO, verb: reply}, code)
    assert interface.check_hello(config, "office", env=env)["interface"] == 2
    argument = _REQUEST_ID if verb == "ready" else None
    payload = {"report": _report_payload(["routes"]), "request": {"interface": 2}}
    with pytest.raises(ActionFailed) as failure:
        interface.run_session(
            config, "office", verb, argument, payload=payload.get(verb), env=env
        )
    assert failure.value.exit_code == 1
    (found,) = failure.value.problems
    assert found.code == problem
    if problem == "holder-version":
        assert found.fix == "th holder provision office"


@pytest.mark.parametrize(
    "context_reply",
    [
        {},
        {"context": {"tunnel": _MAX_NAME, "available": False}},
        {"context": {"tunnel": _MAX_NAME, "available": False}, "tunnels": []},
    ],
)
def test_context_reply_requires_exact_keys(
    th_env, config, loopback_holder, context_reply
):
    env, _ = th_env
    reply = {"routes": _REPORT["routes"], **context_reply}
    _fake_holder(loopback_holder("vm"), {"report": reply})
    payload = _report_payload(["routes"], context=_MAX_NAME)
    if context_reply.keys() == {"context"}:
        assert interface.run_session(
            config, "office", "report", payload=payload, env=env
        ) == (0, reply)
    else:
        with pytest.raises(ActionFailed) as failure:
            interface.run_session(config, "office", "report", payload=payload, env=env)
        assert failure.value.problems[0].code == "holder-reply"


_ALPINE = """NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.21.0
PRETTY_NAME="Alpine Linux v3.21"
"""
_DEBIAN = """PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION_CODENAME=trixie
ID=debian
"""


def test_hello_system(th_env, config, loopback_holder):
    env, _ = th_env
    for alias, text in [("vm", _ALPINE), ("store", _DEBIAN)]:
        release = loopback_holder(alias) / "etc/os-release"
        release.parent.mkdir()
        release.write_text(text, encoding="utf-8")
    _ssh_config(config, env)
    systems = {
        holder: interface.check_hello(config, holder, env=env)["system"]
        for holder in ("office", "store", "lab")
    }
    assert systems == {
        "office": {"platform": platform.system(), "id": "alpine", "id_like": []},
        "store": {"platform": platform.system(), "id": "debian", "id_like": []},
        "lab": {"platform": platform.system(), "id": None, "id_like": []},
    }


def test_local_command_uses_installed_package_from_caller_directory(th_env, tmp_path):
    env, _ = th_env
    decoy = tmp_path / "tunnelholder"
    decoy.mkdir()
    (decoy / "__init__.py").write_text(
        'raise RuntimeError("imported the decoy package")\n', encoding="utf-8"
    )
    result = subprocess.run(
        [*interface._local_command(), "agent", "hello"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    reply = json.loads(result.stdout)
    assert reply["interface"] == interface.INTERFACE_VERSION
    assert reply["version"] == __version__


_ARCHIVE_CLIENT = """
import sys
sys.path.insert(0, sys.argv[1])
from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.holder import interface
reply = interface.check_hello(load_config(paths.config_path()), "lab")
print(reply["interface"], interface.__spec__.loader.archive)
"""


def test_zipapp_local_child(th_env, config):
    env, home = th_env
    source = home / "archive"
    shutil.copytree(
        Path(tunnelholder.__file__).parent,
        source / "tunnelholder",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (source / "__main__.py").write_text(
        "from tunnelholder import cli\nraise SystemExit(cli.main())\n",
        encoding="utf-8",
    )
    archive = home / "tunnelholder.pyz"
    zipapp.create_archive(source, archive)
    # Outside the virtual environment no copy is installed; -I ignores PYTHONPATH.
    python = getattr(sys, "_base_executable", sys.executable)
    result = subprocess.run(
        [python, "-I", "-c", _ARCHIVE_CLIENT, str(archive)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"2 {archive}\n"
