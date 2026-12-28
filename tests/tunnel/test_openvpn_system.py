"""Exercise the holder's OpenVPN system lifecycle with synthetic credentials."""

import json
import os
import pty
import pwd
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
from standins.driver import State
from test_openvpn_login import _terminal_read

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import handoff, login, openconnect, openvpn, ovpn, ovpn_mgmt

_NAME = "vpn"
_HOSTS = ("192.0.2.41", "198.51.100.12")
_REMOTE = "203.0.113.35"
_USERNAME = "synthetic-login-6ab0"
_PASSWORD = """synthetic "pass" \\ and 'quotes' 2f05"""
_PROFILE = f"client\nremote {_REMOTE} 1194 udp\nverb 4\n"


def reply(state, program="openvpn", **values):
    state.update(lambda data: data["replies"].update({program: values}))


@pytest.fixture(params=["local", "ssh"])
def vpn(request, th_env, loopback_holder, run_th, state):
    env, home = th_env
    holder = request.param
    remote = loopback_holder("vm", short_state=True) if holder == "ssh" else home
    env["XDG_STATE_HOME"] = str(home / "s")
    holder_env = {
        **env,
        "HOME": str(remote),
        "XDG_STATE_HOME": str(remote / "s"),
    }
    directory = paths.state_dir(holder_env) / "tunnels"
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    profile = home / "profile.ovpn"
    command = home / "bin" / "password-fixture"
    command.write_text(
        f"#!{sys.executable}\n"
        "from pathlib import Path\n"
        "import json\n"
        "path = Path.home()\n"
        "(path / 'password-called').touch()\n"
        "print(json.loads((path / 'state.json').read_text())['fixture_password'])\n",
        encoding="utf-8",
    )
    command.chmod(0o700)
    state.update(lambda data: data.update(fixture_password=_PASSWORD))
    reply(state, username=_USERNAME, password=_PASSWORD)

    def configure(credentials="client", *, hosts=_HOSTS, challenge="", probe=False):
        terms = "auth-user-pass\n" if credentials is not None else ""
        profile.write_text(_PROFILE + terms + challenge, encoding="utf-8")
        login_fields = (
            f"user = {json.dumps(_USERNAME)}\n"
            'password_command = ["password-fixture"]\n'
            f"credentials = {json.dumps(credentials)}\n"
            if credentials is not None
            else ""
        )
        destination = (
            """
[destination.synthetic]
tunnel = "vpn"
host = "192.0.2.41"
user = "fixture"
port = 22134
"""
            if probe
            else ""
        )
        config.write_text(
            f"""
default_holder = "{holder}"

[holder.local]
kind = "local"

[holder.ssh]
kind = "ssh"
ssh = "test@vm"

[tunnel.vpn]
kind = "openvpn"
config = {json.dumps(str(profile))}
extra_hosts = {json.dumps(hosts)}
{login_fields}
{destination}
""",
            encoding="utf-8",
        )

    def command_for(action, *args, **kwargs):
        return run_th("tunnel", action, _NAME, "--on", holder, *args, **kwargs)

    configure()
    return SimpleNamespace(
        config=config,
        profile=profile,
        remote=remote,
        home=home,
        env=env,
        holder_env=holder_env,
        holder=holder,
        directory=directory,
        configure=configure,
        invoke=command_for,
    )


def _paths(vpn, suffix):
    return vpn.directory / (_NAME + suffix)


def _success(result, message):
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert message in result.stderr + result.stdout


def _clean(vpn, state):
    for suffix in (".pid", ".up", ".sock", ".json"):
        assert not _paths(vpn, suffix).exists()
    snapshot = state.load()
    assert not snapshot["processes"]
    assert not snapshot["interfaces"]
    assert not snapshot["addresses"]
    assert not snapshot["routes"]


def _refusal(problem, text=None):
    assert problem.returncode == 1, (problem.stdout, problem.stderr)
    assert text is None or text in problem.stderr


@pytest.mark.parametrize(
    ("credentials", "version"),
    [("client", "2.6.14"), ("holder", "2.7.0"), (None, "2.6.14")],
)
def test_exact_launch_record_and_stop(vpn, state, calls, credentials, version):
    vpn.configure(credentials)
    reply(state, "openvpn --version", stdout=f"OpenVPN {version} test build\n")
    reply(state, username=_USERNAME, password=_PASSWORD, umask=0o077, setup_after=2)
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    log, pid_file, hook, sock = (
        _paths(vpn, suffix) for suffix in (".log", ".pid", ".up", ".sock")
    )
    device = "th-vpn"
    executable = (vpn.remote / "bin/openvpn").resolve()
    ip = vpn.remote / "bin/ip"
    device_args = [
        "--config",
        "stdin",
        "--script-security",
        "2",
        "--dev",
        device,
        "--dev-type",
        "tun",
        "--disable-dco",
        "--route-nopull",
        "--ifconfig-noexec",
        "--route-noexec",
        "--up",
        f'/bin/sh "{hook}"',
        "--server-poll-timeout",
        "10",
        "--connect-retry",
        "1",
        "--persist-tun",
    ]
    for value in (
        "ifconfig-ipv6",
        "route-ipv6",
        "redirect-gateway",
        "dhcp-option",
        "dns",
    ):
        device_args.extend(["--pull-filter", "ignore", value])
    device_args.extend(["--auth-retry", "none"])
    user = pwd.getpwuid(os.getuid()).pw_name
    if credentials == "client":
        device_args += [
            "--auth-user-pass",
            "--auth-nocache",
            "--management",
            str(sock),
            "unix",
            "--management-query-passwords",
            "--management-client-user",
            user,
        ]
    device_args += ["--daemon", device]
    if version == "2.7.0":
        device_args += ["--dns-updown", "disable"]
    device_args += ["--writepid", str(pid_file), "--log-append", str(log)]
    assert [call["args"] for call in calls() if call["program"] == "sudo"] == [
        ["-v"],
        ["-n", "-v"],
        ["-n", str(executable), *device_args],
    ]
    (launch,) = [
        call for call in calls() if call["program"] == "openvpn" and "stdin" in call
    ]
    assert launch["args"] == device_args
    stdin = _PROFILE
    if credentials == "holder":
        stdin += f"<auth-user-pass>\n{_USERNAME}\n{_PASSWORD}\n</auth-user-pass>\n"
    elif credentials == "client":
        stdin = stdin.replace("verb 4", "verb 2")
    assert launch["stdin"] == stdin
    answers = [call for call in calls() if call["program"] == "openvpn-management"]
    if credentials == "client":
        assert [call["args"] for call in answers] == [
            ["username", "matched"],
            ["password", "matched"],
        ]
        assert answers[0]["stdin"] == f'username "Auth" "{_USERNAME}"'
        escaped = _PASSWORD.replace("\\", "\\\\").replace('"', '\\"')
        assert answers[1]["stdin"] == f'password "Auth" "{escaped}"'
    else:
        assert not answers

    record = records.read(_NAME, vpn.holder_env)
    assert record["record"] == record["interface_version"] == 3
    assert record["definition"]["user"] is None
    assert record["definition"]["credentials"] == credentials
    assert record["pid"] == int(pid_file.read_text())
    assert record["mode"] == "system"
    assert records.match(record, vpn.holder_env).state == "running"
    request_path = paths.runtime_dir(vpn.holder_env) / "requests"
    # The holder removes the completed request and puts its ID in the record.
    assert not list(request_path.glob("*.json"))
    assert len(record["request"]) == 24
    if vpn.holder == "ssh":
        assert any(
            f"agent start {record['request']}" in " ".join(call["args"])
            for call in calls()
            if call["program"] == "ssh"
        )
    for path in (pid_file, hook, log):
        info = path.stat()
        assert (info.st_uid, stat.S_IMODE(info.st_mode)) == (os.getuid(), 0o600)
    ip_text = shlex.quote(str(ip))
    assert hook.read_text() == (
        "set -eu\n"
        '[ "$dev" = th-vpn ] || exit 1\n'
        """case "$ifconfig_local" in ''|*[!0-9.]*) exit 1 ;; esac\n"""
        """case "$tun_mtu" in ''|*[!0-9]*) exit 1 ;; esac\n"""
        f'{ip_text} addr replace "$ifconfig_local/32" dev "$dev"\n'
        f'{ip_text} link set dev "$dev" mtu "$tun_mtu" up\n'
        + "".join(f'{ip_text} route add {host}/32 dev "$dev"\n' for host in _HOSTS)
    )
    assert state.load()["addresses"] == {device: "10.8.0.2/32"}
    assert state.load()["routes"] == {host: f"dev {device}" for host in _HOSTS}
    assert not any(
        secret in " ".join(call["args"])
        for call in calls()
        for secret in (_USERNAME, _PASSWORD)
    )
    for entry in (log, hook, pid_file, _paths(vpn, ".json")):
        assert all(secret not in entry.read_text() for secret in (_USERNAME, _PASSWORD))
    # Stopping uses the record even after the client profile is gone.
    vpn.profile.unlink()
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    _clean(vpn, state)


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("old", "OpenVPN 2.6 or newer is needed"),
        ("missing", "Program 'openvpn' was not found."),
        ("loop", "would cut its own connection"),
        ("unresolved", "No server in the OpenVPN file resolves on this holder."),
        ("zero", "No server in the OpenVPN file resolves on this holder."),
    ],
)
def test_preflight_before_credentials_or_sudo(vpn, state, calls, fault, message):
    if fault == "old":
        reply(state, "openvpn --version", stdout="OpenVPN 2.5.11\n")
    elif fault == "missing":
        (vpn.remote / "bin/openvpn").unlink()
    elif fault == "loop":
        vpn.configure(hosts=(_REMOTE,))
    else:
        invalid_remote = "0.0.0.0" if fault == "zero" else "unresolved.invalid"
        vpn.profile.write_text(
            _PROFILE.replace(_REMOTE, invalid_remote) + "auth-user-pass\n"
        )
    result = vpn.invoke("up")
    _refusal(result, message)
    if fault == "old":
        hint = "In namespace mode you can also put a copy in ~/.local/bin."
        assert hint in result.stderr
    assert not (vpn.home / "password-called").exists()
    assert not any(call["program"] == "sudo" for call in calls())


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"auth_failed": True}, "server refused the credentials"),
        ({"auth_failed": True, "no_pid": True}, "server refused the credentials"),
        ({"connect": "never"}, "did not connect"),
        ({"code": 1, "stderr": "launch failed"}, "did not start"),
        ({"default_route": True}, "default route uses tunnel interface"),
        ({"address": "invalid"}, "did not start"),
    ],
)
def test_rolls_back_failed_start(vpn, state, options, message):
    vpn.configure("holder")
    if "code" in options:
        paths.private_dir(paths.state_dir(vpn.holder_env))
        paths.private_dir(vpn.directory)
        _paths(vpn, ".log").write_text("prior attempt: AUTH_FAILED\n")
    reply(state, **options)
    _refusal(vpn.invoke("up"), message)
    _clean(vpn, state)


def test_management_rejection_rolls_back(vpn, state, calls):
    reply(state, username=_USERNAME, password="expected-synthetic-password")
    _refusal(vpn.invoke("up"), "server refused the credentials")
    assert [
        call["args"] for call in calls() if call["program"] == "openvpn-management"
    ] == [["username", "matched"], ["password", "rejected"]]
    _clean(vpn, state)


def test_composed_password_passed_to_management(vpn, state, calls):
    code = "970143"
    vpn.configure(challenge='static-challenge "One-time code:" 0\n')
    composed = ovpn.compose_password(_PASSWORD, code, "scrv1")
    reply(state, username=_USERNAME, password=composed)
    master, slave = pty.openpty()
    try:
        with subprocess.Popen(
            [sys.executable, "-m", "tunnelholder", "tunnel", "up", _NAME],
            env=vpn.env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        ) as child:
            os.close(slave)
            slave = None
            shown = b""
            deadline = time.monotonic() + 10
            try:
                while b"One-time code:" not in shown:
                    chunk = _terminal_read(master, deadline)
                    assert chunk, shown
                    shown += chunk
                os.write(master, code.encode() + b"\n")
                while chunk := _terminal_read(master, deadline):
                    shown += chunk
                assert child.wait(timeout=2) == 0, shown
                assert b"Tunnel 'vpn' is up." in shown
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        if slave is not None:
            os.close(slave)
        os.close(master)
    assert any(
        call["program"] == "openvpn-management"
        and call["args"] == ["password", "matched"]
        and call["stdin"] == f'password "Auth" "{composed}"'
        for call in calls()
    )
    _success(vpn.invoke("down"), "Stopped 'vpn'.")


def test_replace_refused_before_login_and_under_lock(vpn, state, calls):
    vpn.configure("holder")
    env = vpn.holder_env
    conf = load_config(vpn.config, env=vpn.env)
    body = interface.request_payload(
        conf, _NAME, vpn.holder, replace=True, remotes=[(_REMOTE, 1194, "udp")]
    )
    body["request"] = "e123456789abcdef01234567"
    assert openvpn.preflight(body, env) == (False, [])
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up.")
    (vpn.home / "password-called").unlink()
    before = [call for call in calls() if call["program"] == "sudo"]
    refused = vpn.invoke("up", "--replace")
    assert refused.returncode == 1
    assert f"th tunnel down vpn --on {vpn.holder}" in refused.stderr
    assert f"th tunnel up vpn --on {vpn.holder}" in refused.stderr
    _success(vpn.invoke("up"), "Tunnel 'vpn' is already running.")
    assert not (vpn.home / "password-called").exists()
    result = login.LoginResult(
        "openvpn", {"profile": _PROFILE, "username": _USERNAME, "password": _PASSWORD}
    )
    with pytest.raises(ActionFailed) as error:
        openvpn.start(body, result, env)
    assert error.value.problems[0].code == "openvpn-replace"
    assert [call for call in calls() if call["program"] == "sudo"] == before
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    _clean(vpn, state)


def test_report_silent_destination_and_refuse_mismatch(vpn, state, calls):
    vpn.configure("holder", probe=True)
    _success(vpn.invoke("up"), "Tunnel 'vpn' is up, traffic not confirmed.")
    conf = load_config(vpn.config, env=vpn.env)
    code, report = interface.run_session(
        conf,
        vpn.holder,
        "report",
        env=vpn.env,
        payload={
            "interface": 3,
            "sections": ["tunnels"],
            "context": None,
            "tunnels": [_NAME],
            "hosts": [],
            "probes": [],
        },
    )
    assert code == 0, report
    (tunnel,) = report["tunnels"]
    assert tunnel["record"]["definition"]["kind"] == "openvpn"
    assert tunnel["process"] == "running"
    assert tunnel["interface_present"]
    record = records.read(_NAME, vpn.holder_env)
    command = vpn.remote / "proc" / str(record["pid"]) / "cmdline"
    original = command.read_bytes()
    command.write_bytes(original.replace(b"\0th-vpn\0", b"\0th-else\0"))
    before = [call for call in calls() if call["program"] == "sudo"]
    _refusal(vpn.invoke("down"), "process identity mismatch")
    assert [call for call in calls() if call["program"] == "sudo"] == before
    command.write_bytes(original)
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    _clean(vpn, state)


@pytest.mark.parametrize("state_name", ['a "quote', "a space", "x" * 70])
def test_openvpn_state_path(th_env, run_th, state, calls, state_name):
    env, home = th_env
    env["XDG_STATE_HOME"] = str(home / state_name)
    profile = home / "client.ovpn"
    profile.write_text(_PROFILE + ("auth-user-pass\n" if len(state_name) > 30 else ""))
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    config.write_text(
        f'[holder.lab]\nkind = "local"\n[tunnel.vpn]\nkind = "openvpn"\n'
        f'config = {json.dumps(str(profile))}\nextra_hosts = ["{_HOSTS[0]}"]\n'
    )
    if state_name == "a space":
        ip = home / "bin/ip"
        applet = ip.rename(ip.with_name("multicall"))
        ip.symlink_to(applet.name)
    result = run_th("tunnel", "up", _NAME)
    if state_name == "a space":
        _success(result, "Tunnel 'vpn' is up.")
        _success(run_th("tunnel", "down", _NAME), "Stopped 'vpn'.")
    else:
        problem = (
            "cannot be passed to OpenVPN" if '"' in state_name else "management socket"
        )
        _refusal(result, problem)
        assert not any(call["program"] == "sudo" for call in calls())
    assert not state.load()["processes"]


def _start_inputs(host=_HOSTS[0], remotes=None):
    if remotes is None:
        remotes = [[_REMOTE, 1194, "udp"]]
    definition = {
        "name": _NAME,
        "kind": "openvpn",
        "interface": "th-vpn",
        "hosts": [host],
        "probes": [[host, 22]],
        "remotes": remotes,
        "user": None,
        "credentials": None,
    }
    body = {
        "client": "test",
        "replace": False,
        "mode": "system",
        "tunnel": definition,
        "request": "a" * 24,
    }
    profile = "client\n" + "".join(
        f"remote {h} {p} {proto}\n" for h, p, proto in remotes
    )
    result = login.LoginResult(
        "openvpn", {"profile": profile, "username": None, "password": None}
    )
    return body, result


@pytest.mark.parametrize("suffix", ["", "/32"])
def test_preflight_preserves_host_route(vpn, state, suffix):
    routes = {_HOSTS[0] + suffix: "via 192.0.2.1 dev eth0"}
    state.update(lambda data: data["routes"].update(routes))
    _refusal(vpn.invoke("up"), "already has a host route")
    assert not (vpn.home / "password-called").exists()
    assert state.load()["routes"] == routes


@pytest.mark.parametrize("phase", ["hook", "repair"])
def test_route_arriving_after_preflight(th_env, state, monkeypatch, phase):
    env, _ = th_env
    env["TUNNELHOLDER_TEST_WAIT"] = "0.1"
    routes = {"default": "dev eth0", "192.0.2.0/24": "dev eth0"}
    state.update(lambda data: data["routes"].update(routes))
    step = "_run_launcher" if phase == "hook" else "_verify"
    original = getattr(openvpn, step)

    def conflict(*args):
        routes[_HOSTS[0]] = "via 192.0.2.1 dev eth0"
        state.update(lambda data: data["routes"].update(routes))
        return original(*args)

    monkeypatch.setattr(openvpn, step, conflict)
    with pytest.raises(ActionFailed) as error:
        openvpn.start(*_start_inputs(), env)
    assert error.value.problems[0].code == (
        "start-failed" if phase == "hook" else "route-failed"
    )
    assert state.load()["routes"] == routes
    assert not state.load()["processes"]


def test_cancel_during_pid_acquisition(th_env, state, monkeypatch):
    env, _ = th_env
    wait = openvpn._wait_for_pid

    def cancel(*args):
        assert state.load()["processes"]
        signal.raise_signal(signal.SIGTERM)
        return wait(*args)

    monkeypatch.setattr(openvpn, "_wait_for_pid", cancel)
    with pytest.raises(handoff._Cancelled), handoff._operation():
        openvpn.start(*_start_inputs(), env)
    assert records.read(_NAME, env) is None
    assert not state.load()["processes"]


def test_pending_start_and_failed_rollback(th_env, state, monkeypatch):
    env, _ = th_env
    env["TUNNELHOLDER_TEST_WAIT"] = "0.1"
    body, result = _start_inputs()
    reply(state, connect="never")
    wait = openvpn._wait_for_routes

    def inspect(*args):
        assert openvpn.preflight(body, env) == (False, [])
        return wait(*args)

    def expired(env, *args):
        assert args[:3] == ("-n", "kill", "-INT")
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(openvpn, "_wait_for_routes", inspect)
        patch.setattr(openconnect, "_sudo", expired)
        with pytest.raises(ActionFailed) as error:
            openvpn.start(body, result, env)
    assert [p.code for p in error.value.problems] == ["connect-timeout", "stop-failed"]
    record = records.read(_NAME, env)
    assert records.match(record, env).state == "running"
    with openvpn._change(env):
        openvpn.stop(_NAME, record, env)
    assert not state.load()["processes"]


@pytest.mark.parametrize("restart", [False, True])
def test_stop_during_start_probes(th_env, state, monkeypatch, restart):
    env, _ = th_env
    body, result = _start_inputs()
    newer = {**body, "request": "b" * 24}
    probes = openvpn._probes

    def stopped(*args, **kwargs):
        with openvpn._change(env):
            openvpn.stop(_NAME, records.read(_NAME, env), env)
        if restart:
            monkeypatch.setattr(openvpn, "_probes", probes)
            openvpn.start(newer, result, env)
        return ["ok"]

    monkeypatch.setattr(openvpn, "_probes", stopped)
    with pytest.raises(ActionFailed) as error:
        openvpn.start(body, result, env)
    assert error.value.problems[0].code == "start-failed"
    if restart:
        record = records.read(_NAME, env)
        assert record["request"] == newer["request"]
        assert records.match(record, env).state == "running"
        with openvpn._change(env):
            openvpn.stop(_NAME, record, env)
    assert not state.load()["processes"]


@pytest.mark.parametrize("changed", [False, True])
def test_probe_only_verified_addresses(th_env, state, monkeypatch, capsys, changed):
    env, _ = th_env
    host = "target.example"
    dialed = []

    def resolve(name, port, family, kind, **options):
        address = name
        if name == host:
            address = "127.0.0.9" if changed and state.load()["routes"] else "127.0.0.8"
        return [(family, kind, 6, "", (address, 0))]

    def connect(address, *, timeout):
        dialed.append(address)
        return nullcontext()

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", connect)
    openvpn.start(*_start_inputs(host), env)
    assert dialed == ([] if changed else [("127.0.0.8", 22)])
    assert ("traffic not confirmed" in capsys.readouterr().err) == changed
    with openvpn._change(env):
        openvpn.stop(_NAME, records.read(_NAME, env), env)


def test_auth_failure_with_zombie(th_env, state, monkeypatch):
    env, home = th_env
    reply(state, connect="never")
    wait = openvpn._wait_for_routes

    def exited(record, *args):
        process = home / "proc" / str(record["pid"])
        status = process / "stat"
        status.write_text(status.read_text().replace(") S ", ") Z "))
        (process / "cmdline").write_bytes(b"")
        Path(record["log"]).write_text("AUTH_FAILED")
        return wait(record, *args)

    monkeypatch.setattr(openvpn, "_wait_for_routes", exited)
    with pytest.raises(ActionFailed) as error:
        openvpn.start(*_start_inputs(), env)
    assert [p.code for p in error.value.problems] == ["vpn-auth-failed"]
    assert not any("kill" in call["args"] for call in state.calls())
    directory = paths.state_dir(env) / "tunnels"
    assert list(directory.glob("vpn.*")) == [directory / "vpn.log"]


def test_launch_uses_resolved_ipv4_order(th_env, state, monkeypatch):
    env, home = th_env
    env["XDG_STATE_HOME"] = str(home / "s")
    monkeypatch.setattr(
        openvpn,
        "_addresses",
        lambda host, env: {
            "a.example": ("0.0.0.0", "203.0.113.1", "203.0.113.2"),
            "b.example": ("203.0.113.1", "203.0.113.3"),
            _HOSTS[0]: (_HOSTS[0],),
        }[host],
    )
    remotes = [
        ["a.example", 1194, "udp"],
        ["b.example", 1194, "udp"],
        ["a.example", 443, "tcp"],
    ]
    body, result = _start_inputs(remotes=remotes)
    openvpn.start(body, result, env)
    (started,) = [
        call
        for call in state.calls()
        if "stdin" in call and call["program"] == "openvpn"
    ]
    assert started["stdin"].splitlines() == [
        "client",
        "remote 203.0.113.1 1194 udp",
        "remote 203.0.113.2 1194 udp",
        "remote 203.0.113.3 1194 udp",
        "remote 203.0.113.1 443 tcp-client",
        "remote 203.0.113.2 443 tcp-client",
    ]
    record = records.read(_NAME, env)
    assert record["request"] == body["request"]
    with openvpn._change(env):
        openvpn.stop(_NAME, record, env)


def test_arguments_add_management_only_when_selected():
    params = {
        "program": Path("/usr/sbin/openvpn"),
        "device": "th-vpn",
        "pid_file": Path("/pid"),
        "log": Path("/log"),
        "hook": None,
        "addresses": ["192.0.2.1"],
        "version": (2, 6, 14),
    }
    without = openvpn.arguments("namespace", **params)
    with_management = openvpn.arguments(
        "namespace", **params, management=(Path("/sock"), "root")
    )
    assert without[:-4] == with_management[:-12]
    assert with_management[-12:-4] == [
        "--auth-user-pass",
        "--auth-nocache",
        "--management",
        "/sock",
        "unix",
        "--management-query-passwords",
        "--management-client-user",
        "root",
    ]
    assert without[-4:] == with_management[-4:]
    assert "--route" in without and "--daemon" not in without


def test_stop_version_two_openconnect_record(vpn, state, calls):
    env = vpn.holder_env
    executable = (vpn.remote / "bin/openconnect").resolve()
    pid_file = _paths(vpn, ".pid")
    args = [
        str(executable),
        "--pid-file",
        str(pid_file),
        "--interface",
        "th-vpn",
    ]
    holder_state = State(state.root, vpn.remote)
    pid = state.update(lambda data: holder_state.start_process(data, args))
    record = records.make_record(
        {"name": _NAME, "kind": "anyconnect"},
        pid=int(pid),
        executable=executable,
        interface="th-vpn",
        pid_file=pid_file,
        log=_paths(vpn, ".log"),
        user="test",
        client="fixture",
        env=env,
    )
    record_path = records.write(record, env)
    old = {key: value for key, value in record.items() if key != "request"}
    old.update(record=2, interface_version=2)
    record_path.write_text(json.dumps(old))
    pid_file.write_text(pid + "\n")
    _success(vpn.invoke("down"), "Stopped 'vpn'.")
    assert [call["args"] for call in calls() if call["program"] == "sudo"] == [
        ["-v"],
        ["-n", "kill", "-INT", pid],
    ]
    _clean(vpn, state)


def test_management_deadline_covers_an_incomplete_line():
    client, server = socket.socketpair()
    with client, server:
        server.sendall(b">PASSWORD:Need 'Auth'")
        with pytest.raises(TimeoutError):
            next(ovpn_mgmt.lines(client, deadline=time.monotonic() + 0.05))
