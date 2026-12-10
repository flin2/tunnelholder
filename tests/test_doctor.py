import json
import shlex

import pytest

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.holder import interface
from tunnelholder.sight import doctor
from tunnelholder.ssh.render import render_text

_SSH = """
[holder.office]
kind = "ssh"
ssh = "lab"
"""
_LIMA = """
[holder.vm]
kind = "lima"
"""
_VPN = """
[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "cluster.example.org"
tunnel = "campus"
routes = ["office"]
"""
_TAILNET = """
[tunnel.tailnet]
kind = "tailscale"

[destination.tailhost]
host = "100.64.0.1"
tunnel = "tailnet"
routes = ["office"]
"""


def _configure(env, text):
    path = paths.config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _os_release(home, text):
    path = home / "etc/os-release"
    path.parent.mkdir()
    path.write_text(text, encoding="utf-8")


def _doctor(run_th, expected_exit):
    result = run_th("doctor", "--json")
    assert result.returncode == expected_exit, (result.stdout, result.stderr)
    assert result.stderr == ""
    reply = json.loads(result.stdout)
    assert set(reply) == {"tunnelholder", "command", "ok", "data", "problems"}
    assert reply["command"] == "doctor"
    assert reply["ok"] is (expected_exit == 0)
    assert set(reply["data"]) == {"places"}
    for place in reply["data"]["places"]:
        assert set(place) == {"where", "system", "programs"}
        for program in place["programs"]:
            assert set(program) == {
                "name",
                "required",
                "found",
                "version",
                "minimum",
                "known_good",
                "install",
            }
            assert program["required"] is True
            assert type(program["found"]) is bool
    for problem in reply["problems"]:
        assert set(problem) == {"code", "message", "fix"}
        assert problem["fix"]
    return reply


def _programs(place):
    return {program["name"]: program for program in place["programs"]}


@pytest.mark.parametrize(
    "os_release, system, install",
    [
        (
            'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.23\n',
            "alpine",
            "apk add openconnect",
        ),
        ("ID=debian\n", "debian", "sudo apt install openconnect"),
        ('ID=ubuntu\nID_LIKE="debian"\n', "ubuntu", "sudo apt install openconnect"),
        ('ID=unknown\nID_LIKE="other distro"\n', "unknown", None),
    ],
)
def test_remote_system_and_missing_program(
    th_env, run_th, loopback_holder, os_release, system, install
):
    env, home = th_env
    _configure(env, _SSH + _VPN)
    (home / "bin/limactl").unlink()
    remote = loopback_holder("lab")
    _os_release(remote, os_release)
    (remote / "bin/openconnect").unlink()
    reply = _doctor(run_th, 1)
    client, holder = reply["data"]["places"]
    assert set(_programs(client)) == {"ssh", "openconnect-sso"}
    assert holder["where"] == "office"
    assert holder["system"] == system
    program = _programs(holder)["openconnect"]
    assert program["found"] is False
    assert program["version"] is None
    assert program["minimum"] is None
    assert program["known_good"] == "9.12"
    assert program["install"] == install
    assert reply["problems"] == [
        {
            "code": "program-missing",
            "message": "office needs openconnect.",
            "fix": install or "Install openconnect on office.",
        }
    ]
    if install is None:
        result = run_th("doctor")
        assert result.returncode == 1
        assert "office [unknown] openconnect missing" in result.stdout
        assert result.stderr.splitlines()[-1] == "Install openconnect on office."


@pytest.mark.parametrize(
    "program, args, stream, output, version, minimum",
    [
        ("limactl", "--version", "stdout", "limactl version 2.1.1", "2.1.1", "2.1.2"),
        ("ssh", "-V", "stderr", "OpenSSH_8.3p1, OpenSSL 3.0.0", "8.3p1", "8.4"),
    ],
)
def test_client_minimum(
    th_env, run_th, state, program, args, stream, output, version, minimum
):
    env, _ = th_env
    _configure(env, _LIMA if program == "limactl" else "")
    state.update(
        lambda data: data["replies"].update({f"{program} {args}": {stream: output}})
    )
    reply = _doctor(run_th, 1)
    row = _programs(reply["data"]["places"][0])[program]
    assert row["found"] and row["version"] == version and row["minimum"] == minimum
    assert [problem["code"] for problem in reply["problems"]] == ["program-outdated"]


@pytest.mark.parametrize("version", [None, "12.0"])
def test_globalprotect_uses_the_macos_extra(th_env, monkeypatch, calls, version):
    env, _ = th_env
    path = _configure(
        env, _SSH + _VPN.replace('kind = "anyconnect"', 'kind = "globalprotect"')
    )
    config = load_config(path, env=env)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Darwin")

    def extra_version(name):
        assert name == "pyobjc-framework-WebKit"
        if version is None:
            raise doctor.metadata.PackageNotFoundError(name)
        return version

    monkeypatch.setattr(doctor.metadata, "version", extra_version)
    client = doctor._client(config, env)
    assert client["system"] == "darwin"
    assert set(_programs(client)) == {"ssh", "PyObjC"}
    assert _programs(client)["PyObjC"]["version"] == version
    assert _programs(client)["PyObjC"]["found"] is (version is not None)
    assert all(call["program"] != "gp-saml-gui" for call in calls())


@pytest.mark.parametrize(
    "status, code, fix",
    [
        ("Stopped", "holder-stopped", "th holder start vm"),
        (None, "holder-missing", "th holder create vm"),
    ],
)
def test_lima_holder_unavailable(th_env, run_th, state, calls, status, code, fix):
    env, _ = th_env
    _configure(env, _LIMA)
    if status:
        state.update(
            lambda data: data["instances"].update({"th-vm": {"status": status}})
        )
    reply = _doctor(run_th, 1)
    assert [(problem["code"], problem["fix"]) for problem in reply["problems"]] == [
        (code, fix)
    ]
    assert reply["data"]["places"][1] == {"where": "vm", "system": None, "programs": []}
    assert [call["args"] for call in calls() if call["program"] == "ssh"] == [["-V"]]
    lima_calls = [call["args"][0] for call in calls() if call["program"] == "limactl"]
    assert lima_calls.count("list") == 1
    assert set(lima_calls) == {"--version", "list"}


@pytest.mark.parametrize("mismatch", [False, True])
def test_ssh_holder_unavailable(th_env, run_th, state, mismatch):
    env, _ = th_env
    _configure(env, _SSH)
    if mismatch:
        command = shlex.join(
            [
                "exec",
                "/bin/sh",
                "-c",
                interface._LAUNCHER,
                "tunnelholder",
                "agent",
                "hello",
            ]
        )
        state.update(
            lambda data: data["hosts"].update(
                lab={command: {"stdout": json.dumps({"interface": 2})}}
            )
        )
    reply = _doctor(run_th, 1)
    assert [(problem["code"], problem["fix"]) for problem in reply["problems"]] == [
        ("holder-version", "th holder provision office")
        if mismatch
        else ("holder-unreachable", "ssh -- lab true")
    ]


def test_healthy_doctor_is_read_only(th_env, run_th, state, calls, loopback_holder):
    env, home = th_env
    path = _configure(
        env,
        'default_holder = "vm"\n'
        + _LIMA
        + _SSH
        + _VPN.replace('routes = ["office"]', 'routes = ["office", "vm"]')
        + _TAILNET,
    )
    vm = loopback_holder("vm")
    office = loopback_holder("lab")
    _os_release(home, "ID=debian\n")
    _os_release(vm, "ID=alpine\n")
    _os_release(office, 'ID=ubuntu\nID_LIKE="debian"\n')
    config = load_config(path, env=env)
    ssh = paths.ssh_config_path(env)
    ssh.parent.mkdir()
    ssh.write_text(render_text(config, env), encoding="utf-8")
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Running"}})
    )

    reply = _doctor(run_th, 0)
    assert reply["problems"] == []
    client, vm_place, office_place = reply["data"]["places"]
    assert set(_programs(client)) == {"ssh", "limactl", "openconnect-sso"}
    assert _programs(client)["openconnect-sso"]["version"] == "0.8.1"
    vpn_programs = {"python3", "openconnect", "vpn-slice", "dig", "ip", "sudo"}
    assert set(_programs(vm_place)) == vpn_programs | {"nft"}
    assert set(_programs(office_place)) == vpn_programs | {"tailscale"}
    assert _programs(vm_place)["nft"]["install"] is None
    assert _programs(vm_place)["python3"]["install"] is None
    assert _programs(vm_place)["dig"]["install"] == "apk add bind-tools"
    assert (
        _programs(office_place)["dig"]["install"] == "sudo apt install bind9-dnsutils"
    )
    assert (
        _programs(office_place)["vpn-slice"]["install"] == "uv tool install vpn-slice"
    )
    assert _programs(office_place)["tailscale"]["version"] == "1.2.3"
    assert _programs(office_place)["tailscale"]["install"] is None

    connections = []
    for call in calls():
        program, args = call["program"], call["args"]
        assert program not in {"sudo", "rc-service"}
        if program == "limactl":
            assert args[0] in {"list", "--version"}
        if program in {"openconnect", "openconnect-sso"}:
            assert args == ["--version"]
        if program == "tailscale":
            assert args == ["version"]
        if program == "ssh" and args != ["-V"] and "-G" not in args:
            connections.append(args)
            assert {"ControlMaster=no", "BatchMode=yes", "ConnectTimeout=10"} <= set(
                args
            )
    assert len(connections) == 4
    assert not paths.ssh_control_dir(env).exists()

    result = run_th("doctor")
    assert result.returncode == 0
    assert result.stderr == ""
    assert (
        "office [ubuntu] tailscale 1.2.3 (installed by the holder's user)"
        in result.stdout
    )
    assert "Alpine 3.23" in result.stdout


def test_doctor_config_error(th_env, run_th, calls):
    env, _ = th_env
    _configure(env, "unclosed = [")
    result = run_th("doctor", "--json")
    assert result.returncode == 2
    reply = json.loads(result.stdout)
    assert reply["ok"] is False
    assert reply["problems"]
    assert calls() == []
