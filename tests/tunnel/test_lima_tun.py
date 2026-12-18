"""Check the managed Lima TUN preflight without a VPN or a guest."""

import json
import shlex

import pytest

from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.holder import interface, provision
from tunnelholder.ssh.render import render_text


@pytest.fixture
def configure_lima(th_env, state):
    env, home = th_env
    env["DISPLAY"] = ":99"

    def configure(
        kind, probe_status, *, password_command=False, running=False, extra_only=False
    ):
        tunnel = 'server = "vpn.example.edu"'
        if kind == "openvpn":
            profile = home / "campus.ovpn"
            profile.write_text(
                "client\nremote 203.0.113.31 1194 udp\nauth-user-pass\n",
                encoding="utf-8",
            )
            tunnel = f"config = {json.dumps(str(profile))}"
            if password_command:
                helper = home / "bin/password-fixture"
                helper.write_text('#!/bin/sh\n: > "$HOME/asked"\n', encoding="utf-8")
                helper.chmod(0o700)
                tunnel += '\nuser = "user"\npassword_command = ["password-fixture"]'
        routes = """
[destination.lab]
host = "192.0.2.8"
tunnel = "campus"
routes = ["vm"]
"""
        if extra_only:
            routes = 'extra_hosts = ["192.0.2.8"]'
        path = paths.config_path(env)
        path.parent.mkdir(parents=True)
        path.write_text(
            f"""
[holder.vm]
kind = "lima"

[tunnel.campus]
kind = "{kind}"
{tunnel}
{routes}
""",
            encoding="utf-8",
        )
        config = load_config(path, env=env)
        ssh = paths.ssh_config_path(env)
        ssh.parent.mkdir()
        ssh.write_text(render_text(config, env), encoding="utf-8")

        def agent(verb):
            return interface.session_args(config, "vm", verb, env=env)[-1]

        version = {"interface": interface.INTERFACE_VERSION}
        probe = shlex.join(["exec", "/bin/sh", "-c", provision._TUN_PROBE])
        replies = {
            agent("hello"): {"stdout": json.dumps(version | {"version": __version__})},
            agent("request"): {
                "stdout": json.dumps(
                    version | {"request": "0" * 24, "running": running}
                ),
                "read_stdin": True,
            },
            agent("report"): {
                "stdout": json.dumps({"tunnels": []}),
                "read_stdin": True,
            },
            probe: {"code": probe_status, "stderr": "stand-in diagnostic"},
        }
        state.update(lambda data: data["hosts"].update(vm=replies))
        return probe

    return configure


def _sessions(calls):
    return [
        call["args"]
        for call in calls()
        if call["program"] == "ssh" and "-G" not in call["args"]
    ]


@pytest.mark.parametrize(
    "kind,password_command,probe_status,code,fix",
    [
        ("openvpn", False, 42, "holder-tun", "th holder provision vm"),
        ("openvpn", True, 42, "holder-tun", "th holder provision vm"),
        ("anyconnect", False, 42, "holder-tun", "th holder provision vm"),
        ("globalprotect", False, 42, "holder-tun", "th holder provision vm"),
        ("anyconnect", False, 255, "holder-tun-check", "th holder status vm"),
    ],
)
def test_lima_tun_fails_before_credentials(
    th_env,
    configure_lima,
    run_th,
    calls,
    kind,
    password_command,
    probe_status,
    code,
    fix,
):
    _, home = th_env
    probe = configure_lima(kind, probe_status, password_command=password_command)
    options = ["--no-input"] if password_command else []
    result = run_th("tunnel", "up", "campus", "--json", *options, input="")
    assert result.returncode == 1, result.stderr
    envelope = json.loads(result.stdout)
    [problem] = envelope["problems"]
    assert not envelope["ok"]
    assert problem["code"] == code
    assert "/dev/net/tun" in problem["message"]
    assert fix in problem["fix"]
    assert "destination" not in problem["fix"]

    hello, request, tun = _sessions(calls)
    assert shlex.split(hello[-1])[-1] == "hello"
    assert shlex.split(request[-1])[-1] == "request"
    assert tun[-1] == probe
    assert {"-T", "-n", "BatchMode=yes", "ControlMaster=no"} <= set(tun)
    assert "-t" not in tun
    assert not (home / "asked").exists()
    assert {call["program"] for call in calls()} == {"ssh"}
    assert "stand-in diagnostic" not in result.stdout + result.stderr


def test_lima_tun_extra_hosts_need_destination_for_provision(configure_lima, run_th):
    configure_lima("openvpn", 42, extra_only=True)
    result = run_th("tunnel", "up", "campus", "--on", "vm", "--json", "--no-input")
    assert result.returncode == 1
    [problem] = json.loads(result.stdout)["problems"]
    assert problem["code"] == "holder-tun"
    fix = problem["fix"]
    assert "destination" in fix and "'vm' in its routes" in fix
    assert fix.index("destination") < fix.index("th holder provision vm")


@pytest.mark.parametrize("kind", ["openvpn", "anyconnect"])
def test_running_lima_vpn_skips_tun_check(configure_lima, run_th, calls, kind):
    probe = configure_lima(kind, 42, running=True)
    result = run_th("tunnel", "up", "campus")
    assert result.returncode == 0, result.stderr
    assert "already running" in result.stderr
    assert probe not in [args[-1] for args in _sessions(calls)]
