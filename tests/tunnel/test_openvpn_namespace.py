"""Exercise OpenVPN namespace starts, probes, relay and teardown."""

import json
import os
import shlex
import signal
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from standins.driver import State
from standins.ovpn_server import (
    BANNER,
    DESTINATION_PORT,
    DESTINATIONS,
    openvpn_program,
    openvpn_server,
    wait_for,
)
from test_openvpn_system import _PASSWORD, _USERNAME, _start_inputs, _success, reply

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, records
from tunnelholder.ssh.render import render
from tunnelholder.tunnel import handoff, netns, openvpn

_NAME = "vpn"
_HOSTS = ("192.0.2.14", "198.51.100.22")
_REMOTES = ("203.0.113.14", "203.0.113.22")
_NO_SYSTEM = {"sudo", "ip", "vpn-slice"}


def configure(home, env, holder, profile, hosts, *, credentials="client", port=None):
    config = paths.config_path(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    ssh = 'ssh = "test@vm"' if holder == "ssh" else ""
    config.write_text(
        f'''
default_holder = "{holder}"

[holder.{holder}]
kind = "{holder}"
{ssh}
vpn_mode = "namespace"

[tunnel.vpn]
kind = "openvpn"
config = {json.dumps(str(profile))}
extra_hosts = {json.dumps(hosts)}
'''
        + (
            f"user = {json.dumps(_USERNAME)}\n"
            f'credentials = "{credentials}"\npassword_command = ["password-fixture"]\n'
            if credentials is not None
            else ""
        )
        + (
            f'''
[destination.synthetic]
tunnel = "vpn"
host = "{hosts[0]}"
user = "fixture"
port = {port}
'''
            if port is not None
            else ""
        ),
        encoding="utf-8",
    )
    password = home / "bin/password-fixture"
    password.write_text(
        f"#!{sys.executable}\n"
        "import json\nfrom pathlib import Path\n"
        "home = Path.home()\n"
        "(home / 'password-called').touch()\n"
        "print(json.loads((home / 'state.json').read_text())['fixture_password'])\n",
        encoding="utf-8",
    )
    password.chmod(0o700)
    return config


class Fixture:
    def __init__(self, holder, th_env, loopback_holder, run_th, state):
        self.env, self.home = th_env
        self.holder = holder
        self.remote = (
            loopback_holder("vm", short_state=True) if holder == "ssh" else self.home
        )
        self.env["XDG_STATE_HOME"] = str(self.home / "s")
        self.holder_env = {
            **self.env,
            "HOME": str(self.remote),
            "PATH": f"{self.remote / 'bin'}:{self.env['PATH']}",
            "XDG_STATE_HOME": str(self.remote / "s"),
        }
        self.profile = self.home / "profile.ovpn"
        self.run = run_th
        self.state = state
        state.update(lambda data: data.update(fixture_password=_PASSWORD))
        self.configure()
        self.reply()

    def configure(self, credentials="client", *, hosts=_HOSTS, port=None):
        self.profile.write_text(
            f"client\nremote {_REMOTES[0]} 1194 udp\n"
            f"remote {_REMOTES[1]} 443 tcp-client\n"
            f"verb 4\n" + ("auth-user-pass\n" if credentials is not None else ""),
            encoding="utf-8",
        )
        self.config = configure(
            self.home,
            self.env,
            self.holder,
            self.profile,
            hosts,
            credentials=credentials,
            port=port,
        )

    def reply(self, **values):
        reply(
            self.state,
            "netns openvpn",
            username=_USERNAME,
            password=_PASSWORD,
            **values,
        )

    def path(self, suffix):
        return paths.state_dir(self.holder_env) / "tunnels" / (_NAME + suffix)

    def tunnel(self, action, *args):
        return self.run("tunnel", action, _NAME, "--on", self.holder, *args)

    def record(self):
        return records.read(_NAME, self.holder_env)

    def assert_clean(self):
        for suffix in (".json", ".pid", ".helper", ".sock", ".up"):
            assert not self.path(suffix).exists(), suffix
        snapshot = self.state.load()
        assert snapshot["processes"] == snapshot["namespaces"] == {}


@pytest.fixture(params=("local", "ssh"))
def vpn(request, th_env, loopback_holder, run_th, state, calls):
    if request.param == "local" and sys.platform != "linux":
        pytest.skip("local namespace holder needs Linux")
    fixture = Fixture(request.param, th_env, loopback_holder, run_th, state)
    try:
        yield fixture
    finally:
        if (record := fixture.record()) and record["mode"] == "namespace":
            fixture.tunnel("down")
        assert {call["program"] for call in calls()}.isdisjoint(_NO_SYSTEM)


def _launches(calls):
    return [
        call
        for call in calls()
        if call["program"] == "netns" and call["args"][:1] == ["openvpn"]
    ]


@pytest.mark.parametrize(
    ("credentials", "version"),
    [("client", "2.6.14"), ("holder", "2.7.0"), (None, "2.6.14")],
)
def test_helper_json_record_and_stop(vpn, state, calls, credentials, version):
    vpn.configure(credentials)
    vpn.reply(umask=0o077)
    reply(state, "openvpn --version", stdout=f"OpenVPN {version} test build\n", code=1)
    _success(vpn.tunnel("up"), "Tunnel 'vpn' is up.")
    (launch,) = _launches(calls)
    assert launch["args"] == ["openvpn", _NAME, "--ready", str(vpn.path(".helper"))]
    args = [
        "--config",
        "stdin",
        "--script-security",
        "1",
        "--dev",
        "th-vpn",
        "--dev-type",
        "tun",
        "--disable-dco",
        "--route-nopull",
        "--route",
        _HOSTS[0],
        "255.255.255.255",
        "--route",
        _HOSTS[1],
        "255.255.255.255",
        "--server-poll-timeout",
        "10",
        "--connect-retry",
        "1",
        "--persist-tun",
    ]
    for option in (
        "ifconfig-ipv6",
        "route-ipv6",
        "redirect-gateway",
        "dhcp-option",
        "dns",
    ):
        args += ["--pull-filter", "ignore", option]
    args += ["--auth-retry", "none"]
    profile = (
        "client\nremote 127.0.0.2 1194 udp\nremote 127.0.0.3 443 tcp-client\nverb 4\n"
    )
    if credentials == "client":
        profile = profile.replace("verb 4", "verb 2")
        args += [
            "--auth-user-pass",
            "--auth-nocache",
            "--management",
            str(vpn.path(".sock")),
            "unix",
            "--management-query-passwords",
            "--management-client-user",
            "root",
        ]
    elif credentials == "holder":
        profile += f"<auth-user-pass>\n{_USERNAME}\n{_PASSWORD}\n</auth-user-pass>\n"
    if version == "2.7.0":
        args += ["--dns-updown", "disable"]
    args += ["--writepid", str(vpn.path(".pid")), "--log-append", str(vpn.path(".log"))]
    assert json.loads(launch["stdin"]) == {
        "device": "th-vpn",
        "program": str((vpn.remote / "bin/openvpn").resolve()),
        "arguments": args,
        "input": profile,
        "endpoints": [
            {
                "address": _REMOTES[0],
                "port": 1194,
                "protocol": "udp",
                "inner": "127.0.0.2",
            },
            {
                "address": _REMOTES[1],
                "port": 443,
                "protocol": "tcp",
                "inner": "127.0.0.3",
            },
        ],
    }
    record = vpn.record()
    assert record["record"] == record["interface_version"] == 3
    assert record["mode"] == "namespace"
    assert record["addresses"] == {host: [host] for host in _HOSTS}
    assert record["definition"]["credentials"] == credentials
    assert record["definition"]["user"] is None
    assert len(record["request"]) == 24
    assert record["executable"] == str((vpn.remote / "bin/openvpn").resolve())
    assert record["helper"] == netns.read_ready(vpn.path(".helper"), vpn.holder_env)
    assert record["pid"] == int(vpn.path(".pid").read_text())
    assert records.match(record, vpn.holder_env).state == "running"
    assert records.helper_state(record, vpn.holder_env) == "running"
    for suffix in (".log", ".pid", ".helper", ".json"):
        path = vpn.path(suffix)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert all(secret not in path.read_text() for secret in (_USERNAME, _PASSWORD))
    answers = [
        call["args"] for call in calls() if call["program"] == "openvpn-management"
    ]
    assert answers == (
        [["username", "matched"], ["password", "matched"]]
        if credentials == "client"
        else []
    )
    vpn.profile.unlink()
    _success(vpn.tunnel("down"), "Stopped 'vpn'.")
    assert [call["args"] for call in calls() if call["program"] == "kill"] == [
        ["-INT", str(record["pid"])]
    ]
    vpn.assert_clean()


@pytest.mark.parametrize(
    ("program", "script", "message"),
    [
        (
            "netns capability",
            {
                "available": False,
                "reason": "userns-denied",
                "detail": "test restriction",
            },
            "Namespace mode is unavailable",
        ),
        ("openvpn --version", {"stdout": "OpenVPN 2.5.11\n"}, "OpenVPN 2.6 or newer"),
    ],
)
def test_preflight_before_credentials(vpn, state, calls, program, script, message):
    reply(state, program, **script)
    result = vpn.tunnel("up")
    assert result.returncode == 1 and message in result.stderr
    assert not (vpn.home / "password-called").exists()
    assert not _launches(calls)
    vpn.assert_clean()


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ({"helper": "none"}, "The namespace helper for 'vpn' did not start"),
        ({"ready_after": 4}, "The namespace helper for 'vpn' did not start"),
        ({"auth_failed": True}, "The OpenVPN server refused the credentials"),
        ({"routes": {}}, "OpenVPN did not connect"),
        ({"default": ["th-vpn"]}, "The default route in the tunnel's namespace"),
    ],
)
def test_failed_start_rolls_back(vpn, calls, script, message):
    vpn.configure(None)
    vpn.reply(**script)
    ready = vpn.path(".helper")
    paths.private_dir(paths.private_dir(paths.state_dir(vpn.holder_env)) / "tunnels")
    ready.write_text("stale ready file", encoding="utf-8")
    result = vpn.tunnel("up")
    assert result.returncode == 1 and message in result.stderr
    assert len(_launches(calls)) == 1
    vpn.assert_clean()
    # The delayed launch ended before it could create even a transient fake PID.
    if script.keys() & {"ready_after", "helper"}:
        assert vpn.state.load()["next_pid"] == 1000


def test_management_rejection_rolls_back(vpn, state, calls):
    vpn.reply()
    state.update(lambda data: data.update(fixture_password="incorrect test password"))
    result = vpn.tunnel("up")
    assert result.returncode == 1
    assert "The OpenVPN server refused the credentials" in result.stderr
    assert [
        call["args"] for call in calls() if call["program"] == "openvpn-management"
    ] == [["username", "matched"], ["password", "rejected"]]
    vpn.assert_clean()


def _namespace_inputs(host=_HOSTS[0], remotes=None):
    body, result = _start_inputs(host, remotes)
    return {**body, "mode": "namespace"}, result


def test_refusals_in_request_and_under_lock(vpn, calls):
    _success(vpn.tunnel("up"), "Tunnel 'vpn' is up.")
    (vpn.home / "password-called").unlink()
    refused = vpn.tunnel("up", "--replace")
    assert refused.returncode == 1
    assert f"th tunnel down vpn --on {vpn.holder}" in refused.stderr
    assert not (vpn.home / "password-called").exists()
    body, result = _namespace_inputs()
    with pytest.raises(ActionFailed) as error:
        openvpn.start({**body, "replace": True}, result, vpn.holder_env)
    assert error.value.problems[0].code == "openvpn-replace"

    original_config = vpn.config.read_text()
    vpn.config.write_text(
        original_config.replace('vpn_mode = "namespace"', 'vpn_mode = "system"')
    )
    for options in ((), ("--replace",)):
        refused = vpn.tunnel("up", *options)
        assert refused.returncode == 1
        assert "running in namespace mode" in refused.stderr
        assert f"th tunnel down vpn --on {vpn.holder}" in refused.stderr
    assert not (vpn.home / "password-called").exists()
    with pytest.raises(ActionFailed) as error:
        openvpn.start({**body, "mode": "system"}, result, vpn.holder_env)
    assert error.value.problems[0].code == "tunnel-other-mode"
    assert len(_launches(calls)) == 1
    # Down dispatches by the record, including when the configured mode changed.
    _success(vpn.tunnel("down"), "Stopped 'vpn'.")
    vpn.assert_clean()


def test_system_record_refuses_namespace(vpn, state, calls):
    body, result = _namespace_inputs()
    executable = (vpn.remote / "bin/openvpn").resolve()
    pid_file = vpn.path(".pid")
    remote = State(state.root, vpn.remote)
    pid = int(
        remote.update(
            lambda data: remote.start_process(
                data, [str(executable), "--dev", "th-vpn", "--writepid", str(pid_file)]
            )
        )
    )
    record = records.make_record(
        body["tunnel"],
        pid=pid,
        executable=executable,
        interface="th-vpn",
        pid_file=pid_file,
        log=vpn.path(".log"),
        user="fixture",
        client="test",
        mode="system",
        request=body["request"],
        env=vpn.holder_env,
    )
    records.write(record, vpn.holder_env)
    try:
        for options in ((), ("--replace",)):
            refused = vpn.tunnel("up", *options)
            assert refused.returncode == 1
            assert "running in system mode" in refused.stderr
        with pytest.raises(ActionFailed) as error:
            openvpn.start(body, result, vpn.holder_env)
        assert error.value.problems[0].code == "tunnel-other-mode"
        assert not (vpn.home / "password-called").exists()
        assert not _launches(calls)
    finally:
        remote.signal([str(pid)], "INT")
        records.remove(_NAME, vpn.holder_env)
    vpn.assert_clean()


def test_report_and_relay(vpn):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        vpn.configure(None, hosts=("127.0.0.1",), port=port)
        _success(vpn.tunnel("up"), "Tunnel 'vpn' is up.")
        probe, _ = listener.accept()
        probe.close()
        config = load_config(vpn.config, env=vpn.env)
        for section, context in (
            ("tunnels", None),
            ("namespace", None),
            ("routes", _NAME),
        ):
            argv = interface.session_args(config, vpn.holder, "report", env=vpn.env)
            completed = subprocess.run(
                argv,
                env=vpn.env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                input=json.dumps(
                    {
                        "interface": 3,
                        "context": context,
                        "sections": [section],
                        "tunnels": [_NAME] if section == "tunnels" else [],
                        "hosts": ["127.0.0.1"] if context else [],
                        "probes": [],
                    }
                ),
            )
            assert completed.returncode == 0, (completed.stdout, completed.stderr)
            report = json.loads(completed.stdout)
            if section == "tunnels":
                (item,) = report["tunnels"]
                assert item["mode"] == "namespace"
                assert item["process"] == item["helper"] == "running"
                assert item["interface_present"]
            elif section == "namespace":
                assert report["namespace"]["available"]
                versions = {
                    item["name"]: item["version"]
                    for item in report["namespace"]["programs"]
                }
                assert versions["openvpn"] == "2.6.14"
            else:
                assert report["context"]["available"]
                assert report["routes"]["hosts"]["127.0.0.1"] == {
                    "address": "127.0.0.1",
                    "dev": "th-vpn",
                }

        (proxy,) = [
            value
            for alias in render(config, vpn.env)
            for key, value in alias.options
            if key == "ProxyCommand"
        ]
        with subprocess.Popen(
            shlex.split(proxy),
            env=vpn.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as child:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.sendall(BANNER)
                stdout, stderr = child.communicate(b"", timeout=5)
                assert (child.returncode, stdout, stderr) == (0, BANNER, b"")
            finally:
                if child.poll() is None:
                    child.kill()
        _success(vpn.tunnel("down"), "Stopped 'vpn'.")
    vpn.assert_clean()


def test_cancel_while_handing_off(vpn, monkeypatch, calls):
    body, result = _namespace_inputs()
    send = openvpn._handoff
    helpers = []
    vpn.reply(ready_after=4)

    def cancel(outer, data):
        helpers.append(outer)
        send(outer, data)
        signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(openvpn, "_handoff", cancel)
    with pytest.raises(handoff._Cancelled), handoff._operation():
        openvpn.start(body, result, vpn.holder_env)
    assert helpers[0].poll() is not None
    vpn.assert_clean()
    assert vpn.state.load()["next_pid"] == 1000
    assert not [call for call in calls() if call["program"] == "kill"]


def test_keeps_identity_when_rollback_fails(vpn, monkeypatch):
    body, result = _namespace_inputs()
    vpn.reply(default=["th-vpn"])
    verify = openvpn._verify_namespace

    def assert_pending(*args):
        assert vpn.record() is None
        verify(*args)

    def cannot_stop(*args):
        raise openvpn._failure("stop-failed", "scripted stop failure")

    with monkeypatch.context() as patch:
        patch.setattr(openvpn, "_verify_namespace", assert_pending)
        patch.setattr(openvpn, "_rollback_namespace", cannot_stop)
        with pytest.raises(ActionFailed) as error:
            openvpn.start(body, result, vpn.holder_env)
    assert [p.code for p in error.value.problems] == ["default-route", "stop-failed"]
    record = vpn.record()
    assert records.match(record, vpn.holder_env).state == "running"
    assert netns.read_ready(vpn.path(".helper"), vpn.holder_env) == record["helper"]
    _success(vpn.tunnel("down"), "Stopped 'vpn'.")
    vpn.assert_clean()


def test_stored_address_probe_and_recheck(vpn, monkeypatch, calls):
    host = "target.example"
    body, result = _namespace_inputs(host)
    calls_to_resolve = []
    resolve = openvpn._addresses

    def address(name, env):
        if name == host:
            calls_to_resolve.append(name)
            return ("127.0.0.8",)
        return resolve(name, env)

    inspect_namespace = openvpn._inspect_namespace

    def stop_during_probe(record, addresses, probes, env):
        if probes:
            assert probes == [["127.0.0.8", 22]]
            assert vpn.record() == record
            with openvpn._change(env):
                openvpn.stop(_NAME, record, env)
        return inspect_namespace(record, addresses, probes, env)

    def forbidden(*args, **kwargs):
        pytest.fail("namespace probes must not connect on the holder network")

    monkeypatch.setattr(openvpn, "_addresses", address)
    monkeypatch.setattr(openvpn, "_probes", forbidden)
    monkeypatch.setattr(openvpn, "_inspect_namespace", stop_during_probe)
    with pytest.raises(ActionFailed) as error:
        openvpn.start(body, result, vpn.holder_env)
    assert error.value.problems[0].code == "start-failed"
    assert calls_to_resolve == [host]
    assert len(_launches(calls)) == 1
    vpn.assert_clean()


def test_remote_expansion_discards_zero_and_caps_endpoints(vpn, monkeypatch, calls):
    body, result = _namespace_inputs(remotes=[["server.example", 1194, "udp"]])
    resolve = openvpn._addresses

    def addresses(host, env):
        if host == "server.example":
            return ("0.0.0.0", "203.0.113.4", "203.0.113.5", "203.0.113.4")
        return resolve(host, env)

    with monkeypatch.context() as patch:
        patch.setattr(openvpn, "_addresses", addresses)
        openvpn.start(body, result, vpn.holder_env)
        (launch,) = _launches(calls)
        assert [
            endpoint["address"] for endpoint in json.loads(launch["stdin"])["endpoints"]
        ] == ["203.0.113.4", "203.0.113.5"]
        _success(vpn.tunnel("down"), "Stopped 'vpn'.")

    def too_many(host, env):
        if host == "server.example":
            return tuple(f"203.0.113.{i}" for i in range(1, 66))
        return resolve(host, env)

    monkeypatch.setattr(openvpn, "_addresses", too_many)
    with pytest.raises(ActionFailed) as error:
        openvpn.start(body, result, vpn.holder_env)
    assert error.value.problems[0].code == "start-failed"
    assert "more than 64 server addresses" in str(error.value.problems[0].message)
    assert len(_launches(calls)) == 1
    vpn.assert_clean()


@pytest.mark.netns
@pytest.mark.openvpn
def test_real_namespace_start_relay_status_down(th_env, run_th, state, calls):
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
    with openvpn_server(home, username=_USERNAME, password=_PASSWORD) as server:
        profile.write_text(server.profile(), encoding="utf-8")
        configure(home, env, "local", profile, (target,), port=DESTINATION_PORT)
        result = run_th("tunnel", "up", _NAME)
        record = records.read(_NAME, env)
        try:
            if result.returncode:
                log = paths.state_dir(env) / "tunnels" / "vpn.log"
                pytest.fail(
                    f"{result.stderr}\n{log.read_text() if log.exists() else ''}"
                )
            _success(result, "Tunnel 'vpn' is up.")
            pid, helper = record["pid"], record["helper"]["pid"]
            outer = int(
                Path(f"/proc/{helper}/status").read_text().split("PPid:")[1].split()[0]
            )
            assert Path(record["executable"]).name == "openvpn"
            assert Path(record["executable"]) != wrapper
            assert record["executable"] == os.readlink(f"/proc/{pid}/exe")
            assert server.auth_results == [True]
            relay = run_th(
                "agent",
                "relay",
                "--holder",
                "local",
                _NAME,
                target,
                str(DESTINATION_PORT),
                input="",
            )
            assert (
                relay.returncode == 0 and relay.stdout == BANNER.decode().strip() + "\n"
            )
            profile.unlink()
            _success(run_th("tunnel", "status", _NAME), "up via th-vpn")
        finally:
            if record:
                _success(run_th("tunnel", "down", _NAME), "Stopped 'vpn'.")

        def ended():
            for member in (pid, helper, outer):
                info = netns._process_stat(member, env)
                if info is not None and info[0] != b"Z":
                    return False
            return True

        wait_for(ended, description="all OpenVPN namespace processes ended")
    assert records.read(_NAME, env) is None
    assert {call["program"] for call in calls()}.isdisjoint(_NO_SYSTEM)
