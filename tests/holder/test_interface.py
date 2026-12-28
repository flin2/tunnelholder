import json
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import time
import zipapp
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from standins.driver import install

import tunnelholder
from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.config.model import Tunnel
from tunnelholder.errors import ActionFailed, ConfigError
from tunnelholder.holder import interface, records
from tunnelholder.ssh.render import render, render_text, socket_id
from tunnelholder.tunnel import handoff, login, openconnect, openvpn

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
    "openvpn": "2.6.14",
    "vpn-slice": "0.16.1",
    "dig": "9.18.1",
    "ip": "6.1.0",
    "sudo": None,
    "nft": "1.0.6",
    "tailscale": "1.2.3",
}
_MAX_NAME = "campus123456"
_REQUEST_ID = "f123456789abcdef01234567"
_REMOTES = (("vpn.example.org", 1194, "udp"), ("192.0.2.20", 65535, "tcp"))


def _reported_programs(home, missing=None):
    absent = {missing}
    return [
        {
            "name": name,
            "path": str(home / "bin" / name) if name not in absent else None,
            "version": version if name not in absent else None,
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
        "interface": 3,
        "sections": sections,
        "context": context,
        "tunnels": [_MAX_NAME] if context is None else [],
        "hosts": ["198.51.100.6"],
        "probes": [["198.51.100.6", 2222]],
    }


def test_report_probes_every_routed_address_once_per_port(th_env, monkeypatch):
    env, _ = th_env
    host, missing = "cluster.example.org", "missing.example.org"
    addresses = ("127.0.0.1", "127.0.0.2")
    payload = _report_payload(["probes", "routes"])
    payload["hosts"] = [host, missing, host]
    payload["probes"] = [[host, 22], [host, 2222], [missing, 22]]
    lookups, attempts, reply = [], [], {}

    def resolve(name, env):
        lookups.append(name)
        return addresses if name == host else ()

    def connect(endpoint, *, timeout):
        attempts.append(endpoint)
        if endpoint == (addresses[1], 2222):
            raise ConnectionRefusedError
        return nullcontext()

    monkeypatch.setattr(interface, "_message", lambda *fields: payload)
    monkeypatch.setattr(interface, "_reply", reply.update)
    monkeypatch.setattr(openconnect, "_addresses", resolve)
    monkeypatch.setattr(openconnect, "_route", lambda *args: "camp0")
    monkeypatch.setattr(openconnect, "_default_devices", lambda env: ["eth0"])
    monkeypatch.setattr(openconnect.socket, "create_connection", connect)
    interface.report(SimpleNamespace(env=env))
    assert lookups == [host, missing]
    assert sorted(attempts) == [(ip, port) for ip in addresses for port in (22, 2222)]
    assert [item["ok"] for item in reply["probes"]] == [True, False, False]
    assert reply["routes"]["hosts"][missing] == {"address": None, "dev": None}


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
        "credentials": None,
        "remotes": None,
        "hosts": ["198.51.100.6", "192.0.2.8"],
        "probes": [["198.51.100.6", 2222]],
    }
    with pytest.raises(ConfigError, match="routes no hosts") as failure:
        interface.build_definition(config, "empty", "office")
    assert failure.value.exit_code == 2


def test_globalprotect_definition_defaults(config):
    tunnel = Tunnel(kind="globalprotect", server="vpn.example.edu", user="alice")
    config = replace(config, tunnels={_MAX_NAME: tunnel})
    definition = interface.build_definition(config, _MAX_NAME, "office")
    assert definition["user"] == "alice"
    assert definition["entry"] == "portal"
    assert definition["client_os"] == "linux"
    assert definition["legacy_tls"] is False
    assert definition["interface"] == f"th-{_MAX_NAME}"


def test_tailscale_definition_defaults(config, monkeypatch):
    config = _namespace_holder(config, "office")
    monkeypatch.setattr(interface.socket, "gethostname", lambda: "Desk_Top.example.org")
    payload = interface.request_payload(config, "tailnet", "office", replace=True)
    assert payload == {
        "interface": 3,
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
            "credentials": None,
            "remotes": None,
            "hosts": [],
            "probes": [],
        },
    }


@pytest.fixture
def openvpn_config(config):
    tunnel = Tunnel(
        kind="openvpn",
        config="/vpn/private-profile.ovpn",
        password_command=("pass", "sample-secret"),
        user="sample-username",
    )
    return replace(config, tunnels={**config.tunnels, _MAX_NAME: tunnel})


@pytest.mark.parametrize("holder", ["office", "lab"])
@pytest.mark.parametrize("credentials", ["client", "holder", None])
def test_openvpn_request_round_trip(
    th_env, openvpn_config, loopback_holder, holder, credentials
):
    env, home = th_env
    if holder == "office":
        holder_home = loopback_holder("vm", short_state=True)
    else:
        holder_home = home
        env["XDG_STATE_HOME"] = str(home / "s")
    if credentials == "holder":
        tunnel = replace(openvpn_config.tunnels[_MAX_NAME], credentials="holder")
        openvpn_config = replace(openvpn_config, tunnels={_MAX_NAME: tunnel})
    request = interface.request_payload(
        openvpn_config,
        _MAX_NAME,
        holder,
        replace=False,
        remotes=_REMOTES,
        asks_credentials=credentials is not None,
    )
    definition = request["tunnel"]
    assert definition["remotes"] == [list(remote) for remote in _REMOTES]
    assert definition["credentials"] == credentials
    assert definition["user"] is None
    assert {"config", "password_command"}.isdisjoint(definition)
    code, reply = interface.run_session(
        openvpn_config, holder, "request", payload=request, env=env
    )
    assert code == 0, reply
    request_id = reply["request"]
    assert reply == {
        "interface": 3,
        "request": request_id,
        "problems": [],
        "running": False,
    }
    file = holder_home / "run/tunnelholder/requests" / f"{request_id}.json"
    stored = file.read_text(encoding="utf-8")
    assert json.loads(stored)["body"] == request
    assert all(
        secret not in stored
        for secret in ("private-profile.ovpn", "sample-username", "sample-secret")
    )


@pytest.mark.parametrize(
    "field, value",
    [
        ("remotes", None),
        ("remotes", []),
        ("remotes", [["vpn.example.org", 1194, "udp"]] * 33),
        ("remotes", [["vpn.example.org", 0, "udp"]]),
        ("remotes", [["vpn.example.org", True, "tcp"]]),
        ("remotes", [["vpn.example.org", 65536, "tcp"]]),
        ("remotes", [["vpn.example.org", 1194, "udp6"]]),
        ("remotes", [["vpn example.org", 1194, "udp"]]),
        ("remotes", [["edge..vpn", 1194, "udp"]]),
        ("remotes", [["a" * 64 + ".vpn", 1194, "udp"]]),
        ("remotes", [["2001:db8::1", 1194, "udp"]]),
        ("remotes", [["192.0.2.256", 1194, "udp"]]),
        ("remotes", [["vpn.example.org", 1194]]),
        ("remotes", {"host": "vpn.example.org", "port": 1194, "protocol": "udp"}),
        ("config", "/vpn/private-profile.ovpn"),
        ("password_command", ["pass", "sample-secret"]),
        ("user", "sample-username"),
        ("credentials", "sample-secret"),
    ],
)
def test_invalid_openvpn_definition(run_th, th_env, openvpn_config, field, value):
    env, _ = th_env
    request = interface.request_payload(
        openvpn_config, _MAX_NAME, "lab", replace=False, remotes=_REMOTES
    )
    request["tunnel"][field] = value
    result = run_th("agent", "request", input=json.dumps(request))
    assert result.returncode == 2
    assert json.loads(result.stdout)["problems"][0]["code"] == "invalid-agent-input"
    assert not paths.runtime_dir(env).exists()
    assert all(
        secret not in result.stdout + result.stderr
        for secret in ("private-profile.ovpn", "sample-username", "sample-secret")
    )


@pytest.mark.parametrize(
    "field, value",
    [("remotes", [["vpn.example.org", 1194, "udp"]]), ("credentials", "client")],
)
def test_non_openvpn_definition_rejects_openvpn_values(run_th, config, field, value):
    request = interface.request_payload(config, _MAX_NAME, "lab", replace=False)
    request["tunnel"][field] = value
    result = run_th("agent", "request", input=json.dumps(request))
    assert result.returncode == 2
    assert json.loads(result.stdout)["problems"][0]["code"] == "invalid-agent-input"


@pytest.fixture
def openvpn_program(th_env):
    _, home = th_env
    script = home / "bin/openvpn"
    script.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' 'OpenVPN 2.6.14 test build' 'OpenSSL 3.2.1'\n"
        "exit 1\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    return script


def test_openvpn_program_report(openvpn_program, run_th):
    result = run_th(
        "agent", "report", input=json.dumps(_report_payload(["programs", "namespace"]))
    )
    assert result.returncode == 0, result.stderr
    reply = json.loads(result.stdout)
    for programs in (reply["programs"], reply["namespace"]["programs"]):
        (program,) = [entry for entry in programs if entry["name"] == "openvpn"]
        assert program == {
            "name": "openvpn",
            "path": str(openvpn_program),
            "version": "2.6.14",
        }


@pytest.mark.parametrize("holder", ["lab", "office", "store"])
def test_credentials_session_arguments(th_env, config, holder):
    env, _ = th_env
    _ssh_config(config, env)
    command = ["agent", "credentials", _MAX_NAME, "--request", _REQUEST_ID]
    args = interface.session_args(
        config, holder, "credentials", _MAX_NAME, request=_REQUEST_ID, env=env
    )
    if holder == "lab":
        assert args == [*interface._local_command(), *command]
    else:
        assert args[-2] == ("alice@vm" if holder == "office" else "store")
        assert shlex.split(args[-1])[-len(command) :] == command
        assert "-T" in args and "-t" not in args and "-n" not in args


@pytest.mark.parametrize(
    "verb, name, request_id",
    [
        ("hello", None, _REQUEST_ID),
        ("credentials", _MAX_NAME, None),
        ("credentials", _MAX_NAME, _REQUEST_ID.upper()),
        ("credentials", "invalid/name", _REQUEST_ID),
    ],
)
def test_invalid_credentials_session_arguments(th_env, config, verb, name, request_id):
    env, _ = th_env
    with pytest.raises(ConfigError):
        interface.session_args(config, "lab", verb, name, request=request_id, env=env)


@pytest.mark.parametrize("kind", ["anyconnect", "openvpn", "tailscale"])
def test_openvpn_start_and_stop_dispatch(
    th_env, openvpn_config, openvpn_program, run_th, state, calls, monkeypatch, kind
):
    env, _ = th_env
    body = interface.request_payload(
        openvpn_config,
        _MAX_NAME,
        "lab",
        replace=False,
        remotes=_REMOTES,
        asks_credentials=False,
    )
    definition = body["tunnel"]
    assert interface.preflight(body, env) == (False, [])
    started = []
    monkeypatch.setattr(openvpn, "start", lambda *args: started.append(args))
    login_result = login.LoginResult("openvpn", {})
    handoff.start_tunnel(body, login_result, env)
    assert started == [(body, login_result, env)]

    directory = paths.state_dir(env) / "tunnels"
    pid_file = directory / f"{_MAX_NAME}.pid"
    args = [
        str(openvpn_program.resolve()),
        "--writepid",
        str(pid_file),
        "--dev",
        definition["interface"],
    ]
    pid = int(state.update(lambda data: state.start_process(data, args)))
    path = records.write(
        records.make_record(
            definition,
            pid=pid,
            executable=openvpn_program,
            interface=definition["interface"],
            pid_file=pid_file,
            log=directory / f"{_MAX_NAME}.log",
            user="alice",
            client="lab",
            request=_REQUEST_ID,
            env=env,
        ),
        env,
    )
    result = run_th("agent", "stop", _MAX_NAME, kind)
    assert result.returncode == 0, result.stderr
    assert not path.exists()
    assert not state.load()["processes"]
    assert any(
        call["args"] == ["-n", "kill", "-INT", str(pid)]
        for call in calls()
        if call["program"] == "sudo"
    )
    assert all(call["program"] != "tailscale" for call in calls())


def _namespace_holder(config, name):
    holder = replace(config.holders[name], vpn_mode="namespace")
    return replace(config, holders={**config.holders, name: holder})


def test_lima_default_request_mode(config):
    assert config.holders["store"].vpn_mode == "system"
    assert interface.holder_mode(config.holders["store"]) == "system"
    assert (
        interface.request_payload(config, _MAX_NAME, "store", replace=False)["mode"]
        == "system"
    )


def test_lima_namespace_requests_keep_tailnet_in_system_mode(config):
    config = _namespace_holder(config, "store")
    for name, mode in ((_MAX_NAME, "namespace"), ("tailnet", "system")):
        assert (
            interface.request_payload(config, name, "store", replace=False)["mode"]
            == mode
        )


def test_round_trips(th_env, config, loopback_holder, calls):
    env, home = th_env
    remote = loopback_holder("vm")
    request = interface.request_payload(config, _MAX_NAME, "office", replace=False)
    assert request["mode"] == "system"
    hello = {
        "interface": 3,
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
            "interface": 3,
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
        "interface": 3,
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
            "#!/bin/sh\nprintf '%s\\n' '{\"interface\": 2}'\n", encoding="utf-8"
        )
    with pytest.raises(ActionFailed) as failure:
        interface.check_hello(config, "office", env=env)
    assert failure.value.exit_code == 1
    (problem,) = failure.value.problems
    assert (problem.code, problem.fix) == (expected, "th holder provision office")
    if installed:
        assert "does not speak interface 3. It reports interface 2." in problem.message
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
        "version-2",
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
    elif case == "version-2":
        data["interface"] = 2
        del data["tunnel"]["credentials"]
        del data["tunnel"]["remotes"]
    elif case == "unknown-key":
        data["extra"] = None
    elif case == "missing-mode":
        del data["mode"]
    else:
        data["mode"] = "other" if case == "unknown-mode" else "namespace"
    result = run_th("agent", "request", input=json.dumps(data))
    assert result.returncode == 2
    reply = json.loads(result.stdout)
    assert reply["interface"] == 3
    assert reply["problems"][0]["code"] == "invalid-agent-input"
    if case in {"version-1", "version-2"}:
        assert "must use interface version 3" in result.stderr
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
        {"interface": 2},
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


def test_saved_v2_request_after_update(run_th, th_env, config, calls):
    env, _ = th_env
    body = interface.request_payload(config, "tailnet", "lab", replace=False)
    old = {**body, "interface": 2, "tunnel": body["tunnel"].copy()}
    del old["tunnel"]["credentials"]
    del old["tunnel"]["remotes"]
    saved = {"body": old, "progress": None, "expires": time.time() + 120}
    with interface._requests(env) as directory:
        path = directory / f"{_REQUEST_ID}.json"
        interface._write(path, saved)

    for verb in ("start", "ready", "feed"):
        result = run_th("agent", verb, _REQUEST_ID, input="")
        assert result.returncode == 2
        assert "must use interface version 3" in result.stderr
    assert not calls()

    interface._write(path, {**saved, "expires": 0})
    result = run_th("agent", "request", input=json.dumps(body))
    assert result.returncode == 0, result.stderr
    assert not path.exists()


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
        assert reply == {"interface": 3, "ready": True}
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


@pytest.fixture
def routed(th_env):
    env, _ = th_env
    config = load_config(
        Path(__file__).resolve().parents[2] / "examples/config.toml", env
    )
    edge = replace(config.holders["office"], ssh="cluster-office")
    return replace(config, holders={**config.holders, "edge": edge})


def _status_argv(config, env, holder="office", verb="report"):
    return interface.session_args(
        config,
        holder,
        verb,
        read_only=True,
        batch=True,
        aliases=render(config, env),
        env=env,
    )


def _proxy_args(settings):
    proxy = next(
        line.split(" ", 1)[1] for line in settings if line.startswith("proxycommand ")
    )
    return shlex.split(proxy.replace("%%", "%"))


@pytest.mark.parametrize("verb", ["report", "hello"])
def test_status_jump(th_env, state, routed, verb):
    env, _ = th_env
    _ssh_config(routed, env, "Host vm\n    RemoteCommand tmux attach\n")
    args = _status_argv(routed, env, verb=verb)
    hop = _proxy_args(_effective(state, args, env))
    assert hop[-4:] == ["-W", "[100.64.0.10]:22", "--", "vm"]
    settings = _effective(state, hop, env)
    socket = next(a.socket_path for a in render(routed, env) if a.name == "vm")
    assert {
        "batchmode yes",
        "controlmaster false",
        "connecttimeout 10",
        "hostname 127.0.0.1",
        "port 2223",
        "hostkeyalias vm",
        f"controlpath {socket}",
    } <= set(settings)
    assert "remotecommand tmux attach" not in settings
    ordinary = interface.session_args(routed, "office", verb, env=env)
    assert "proxyjump vm" in _effective(state, ordinary, env)
    assert not paths.ssh_control_dir(env).exists()


def test_nested_status_relay(th_env, state, routed):
    env, _ = th_env
    config = _namespace_holder(routed, "office")
    _ssh_config(config, env)
    args = _status_argv(config, env, "edge")
    relay = _proxy_args(_effective(state, args, env))
    assert relay[-2] == "office-vm"
    ordinary = interface.session_args(config, "edge", "report", env=env)
    assert relay[-1] == _proxy_args(_effective(state, ordinary, env))[-1]
    assert relay[-1].endswith("agent relay --holder office campus login.example.edu 22")
    jump = _proxy_args(_effective(state, relay, env))
    assert jump[-4:] == ["-W", "[100.64.0.10]:22", "--", "vm"]
    for hop in (relay, jump):
        assert {"controlmaster false", "batchmode yes", "connecttimeout 10"} <= set(
            _effective(state, hop, env)
        )
    _ssh_config(config, env, "Host vm\n    Port 8888\n")
    with pytest.raises(ActionFailed, match="does not reach Lima holder"):
        _status_argv(config, env, "edge")


@pytest.mark.parametrize("holder", ["office", "edge"])
@pytest.mark.parametrize(
    "custom", ["ProxyJump user@elsewhere", "ProxyCommand ssh mine"]
)
def test_status_leaves_custom_proxy(th_env, state, routed, holder, custom):
    env, _ = th_env
    config = _namespace_holder(routed, "office")
    target = config.holders[holder].ssh
    _ssh_config(config, env, f"Host {target}\n    {custom}\n")
    args = _status_argv(config, env, holder)
    assert custom.lower() in _effective(state, args, env)
    assert not any(arg.startswith("ProxyCommand=") for arg in args)


def test_status_leaves_local_relay(th_env, state, routed):
    env, _ = th_env
    local = replace(
        routed.holders["office"], kind="local", ssh=None, vpn_mode="namespace"
    )
    config = replace(routed, holders={**routed.holders, "office": local})
    _ssh_config(config, env)
    args = _status_argv(config, env, "edge")
    assert not any(arg.startswith("ProxyCommand=") for arg in args)
    relay = _proxy_args(_effective(state, args, env))
    assert relay[: len(interface._local_command())] == interface._local_command()


def test_status_external_jump(th_env, state, routed):
    env, _ = th_env
    office = replace(routed.holders["office"], ssh="alice%group@outside")
    config = replace(routed, holders={**routed.holders, "office": office})
    _ssh_config(
        config, env, "Host outside\n    Port 2022\nHost cluster-office\n    Port 2222\n"
    )
    args = _status_argv(config, env, "edge")
    hop = _proxy_args(_effective(state, args, env))
    assert hop[-4:] == ["-W", "[login.example.edu]:2222", "--", "alice%group@outside"]
    assert any("alice%%group" in arg for arg in args)
    assert {
        "user alice%group",
        "port 2022",
        "batchmode yes",
        "controlmaster false",
    } <= set(_effective(state, hop, env))


@pytest.mark.parametrize("holder", ["office", "edge"])
@pytest.mark.parametrize("verb", ["report", "hello"])
def test_status_routed_control_path_none(th_env, state, routed, holder, verb):
    env, _ = th_env
    config = _namespace_holder(routed, "office")
    target = config.holders[holder].ssh
    _ssh_config(config, env, f"Host {target}\n    ControlPath none\n")
    args = _status_argv(config, env, holder, verb)
    settings = _effective(state, args, env)
    socket = next(a.socket_path for a in render(config, env) if a.name == target)
    assert f"controlpath {socket}" in settings
    hop = _proxy_args(settings)
    assert {"controlmaster false", "batchmode yes", "connecttimeout 10"} <= set(
        _effective(state, hop, env)
    )
    assert not paths.ssh_control_dir(env).exists()


def test_status_preserves_jump_socket(th_env, state, routed):
    env, _ = th_env
    _ssh_config(
        routed, env, 'Host office-vm\n    ControlPath "/example/path with %%/%C"\n'
    )
    ordinary = interface.session_args(routed, "office", "report", env=env)
    status = _status_argv(routed, env)
    path = next(
        line
        for line in _effective(state, ordinary, env)
        if line.startswith("controlpath ")
    )
    assert path.startswith("controlpath /example/path with %/")
    assert path in _effective(state, status, env)


def test_status_respects_command_proxy(th_env, state, routed):
    env, _ = th_env
    _ssh_config(
        routed,
        env,
        'Match host office-vm command "* agent report"\n    ProxyCommand ssh mine\n',
    )
    probe = subprocess.run(
        [
            state.load()["real_ssh"],
            "-G",
            "-F",
            str(paths.ssh_config_path(env)),
            "office-vm",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if "unsupported match attribute command" in probe.stderr.lower():
        pytest.skip("ssh lacks Match command")
    assert probe.returncode == 0, probe.stderr
    assert "proxycommand ssh mine" in _effective(state, _status_argv(routed, env), env)
    hello = _status_argv(routed, env, verb="hello")
    assert _proxy_args(_effective(state, hello, env))[-1] == "vm"


@pytest.mark.parametrize("holder", ["office", "store"])
def test_credentials_use_dedicated_ssh(th_env, config, state, holder):
    env, _ = th_env
    _ssh_config(
        config,
        env,
        "Host *\n    ControlMaster auto\n    ControlPath /example/connection\n"
        "    ServerAliveInterval 90\n    ServerAliveCountMax 5\n"
        "    BatchMode no\n    ConnectTimeout 60\n\n",
    )
    args = interface.session_args(
        config, holder, "credentials", _MAX_NAME, request=_REQUEST_ID, env=env
    )
    settings = _effective(state, args, env)
    assert {
        "controlmaster false",
        "batchmode yes",
        "connecttimeout 10",
        "serveraliveinterval 10",
        "serveralivecountmax 3",
    }.issubset(settings)
    assert not any(
        line.startswith("controlpath ") and line != "controlpath none"
        for line in settings
    )
    ordinary = interface.session_args(config, holder, "report", env=env)
    assert {
        "controlmaster auto",
        "controlpath /example/connection",
        "serveraliveinterval 90",
    }.issubset(_effective(state, ordinary, env))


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
_HELLO = {"interface": 3, "version": "0", "python": "3", "system": {}}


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


@pytest.mark.parametrize("pre_rendered", [False, True])
def test_hello_ssh_options_and_timeouts(
    th_env, config, calls, loopback_holder, monkeypatch, pre_rendered
):
    env, _ = th_env
    _fake_holder(loopback_holder("store"), {"hello": _HELLO})
    _ssh_config(config, env, "Host store\n    ControlPath none\n\n")
    aliases = tuple(render(config, env))
    socket_path = next(alias.socket_path for alias in aliases if alias.name == "store")
    renders = []
    timeouts = []
    original_run = interface.run.run

    def render_aliases(config, env):
        renders.append(1)
        return render(config, env)

    def record_run(argv, *, timeout, **kwargs):
        timeouts.append(timeout)
        return original_run(argv, timeout=timeout, **kwargs)

    monkeypatch.setattr(interface, "render", render_aliases)
    monkeypatch.setattr(interface.run, "run", record_run)
    options = {"aliases": aliases} if pre_rendered else {}
    assert interface.check_hello(config, "store", env=env, **options) == _HELLO
    diagnostic_reply = interface.check_hello(
        config, "store", read_only=True, batch=True, timeout=20, env=env, **options
    )
    assert diagnostic_reply == _HELLO
    assert len(renders) == (0 if pre_rendered else 2)
    assert timeouts == [5, 180, 5, 20]
    default_query, default, diagnostic_query, diagnostic = [
        call["args"] for call in calls() if call["program"] == "ssh"
    ]
    assert "-G" in default_query and "-G" in diagnostic_query
    shared = {"-n", "-T", f'ControlPath="{socket_path}"'}
    assert shared <= set(default) & set(diagnostic)
    assert "BatchMode=yes" not in default
    assert "ControlMaster=no" not in default
    assert {"BatchMode=yes", "ConnectTimeout=10", "ControlMaster=no"} <= set(diagnostic)
    assert "ControlPersist=60" not in diagnostic


def test_reused_aliases_keep_lima_pin_check(th_env, config, calls):
    env, _ = th_env
    aliases = render(config, env)
    _ssh_config(config, env, "Host store\n    HostName 192.0.2.8\n\n")
    with pytest.raises(ActionFailed) as failure:
        interface.check_hello(config, "store", read_only=True, aliases=aliases, env=env)
    (problem,) = failure.value.problems
    assert problem.code == "holder-ssh-alias"
    assert "hostname '192.0.2.8', expected '127.0.0.1'" in problem.message
    [query] = calls()
    assert query["program"] == "ssh"
    assert "-G" in query["args"]


def test_explicit_empty_aliases(th_env, config, state, monkeypatch):
    env, _ = th_env
    _ssh_config(config, env)

    def unexpected_render(*args):
        pytest.fail("An explicit alias sequence must not be rendered again.")

    monkeypatch.setattr(interface, "render", unexpected_render)
    argv = interface.session_args(config, "office", "hello", aliases=(), env=env)
    socket_path = paths.ssh_control_dir(env) / socket_id(["alice@vm"])
    assert f"controlpath {socket_path}" in _effective(state, argv, env)
    with pytest.raises(ActionFailed) as failure:
        interface.session_args(config, "store", "hello", aliases=(), env=env)
    assert failure.value.problems[0].code == "holder-ssh-alias"


@pytest.mark.parametrize("verb, argument", [("hello", []), ("ready", [_REQUEST_ID])])
def test_no_input_sessions(th_env, config, loopback_holder, verb, argument):
    env, _ = th_env
    _fake_holder(
        loopback_holder("vm"),
        {"hello": _HELLO, "ready": {"interface": 3, "ready": True}},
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
        ("ready", {"interface": 2, "ready": True}, 0, "holder-version"),
        ("request", {"interface": 3, "request": "a" * 23}, 0, "holder-reply"),
        ("ready", {"interface": 3, "ready": True}, 1, "holder-reply"),
        ("report", {"routes": None, "probes": []}, 0, "holder-reply"),
    ],
)
def test_reply_checks(th_env, config, loopback_holder, verb, reply, code, problem):
    env, _ = th_env
    _fake_holder(loopback_holder("vm"), {"hello": _HELLO, verb: reply}, code)
    assert interface.check_hello(config, "office", env=env)["interface"] == 3
    argument = _REQUEST_ID if verb == "ready" else None
    payload = {"report": _report_payload(["routes"]), "request": {"interface": 3}}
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
    assert result.stdout == f"3 {archive}\n"
