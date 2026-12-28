import json
import shlex
import sys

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
_OPENVPN = """
[tunnel.provider]
kind = "openvpn"
config = "/example/provider.ovpn"

[destination.login]
host = "login.example.org"
tunnel = "provider"
routes = ["office"]
"""
_OPENVPN_HOME_FIX = (
    "Install OpenVPN 2.6 or newer under the home directory. See the holders page."
)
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


def _doctor(run_th, expected_exit, *, namespace=None):
    result = run_th("doctor", "--json")
    assert result.returncode == expected_exit, (result.stdout, result.stderr)
    assert result.stderr == ""
    reply = json.loads(result.stdout)
    assert set(reply) == {"tunnelholder", "command", "ok", "data", "problems"}
    assert reply["command"] == "doctor"
    assert reply["ok"] is (expected_exit == 0)
    assert set(reply["data"]) == {"places"}
    for place in reply["data"]["places"]:
        keys = {"where", "system", "programs"}
        if place["where"] == namespace:
            keys.add("namespace")
        assert set(place) == keys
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


@pytest.mark.parametrize(
    "mode,version,outdated",
    [
        ("namespace", "8.10", True),
        ("namespace", "9.12", False),
        ("system", "8.10", False),
    ],
)
def test_holder_openconnect_minimum(
    th_env, run_th, state, loopback_holder, mode, version, outdated
):
    env, _ = th_env
    _configure(env, _SSH + f'vpn_mode = "{mode}"\n' + _VPN)
    loopback_holder("lab")
    state.update(
        lambda data: data["replies"].update(
            {"openconnect --version": {"stdout": f"OpenConnect version v{version}\n"}}
        )
    )
    report = _doctor(
        run_th, int(outdated), namespace="office" if mode == "namespace" else None
    )
    row = _programs(report["data"]["places"][1])["openconnect"]
    assert row["version"] == version
    assert row["minimum"] == ("8.20" if mode == "namespace" else None)
    assert [p["code"] for p in report["problems"]] == (
        ["program-outdated"] if outdated else []
    )
    if outdated:
        assert "openconnect 8.20 or newer" in report["problems"][0]["message"]


@pytest.mark.parametrize("mode", ["system", "namespace"])
@pytest.mark.parametrize("openconnect", [False, True])
@pytest.mark.parametrize("tailnet", [False, True])
def test_openvpn_required_programs(
    th_env, run_th, loopback_holder, mode, openconnect, tailnet
):
    env, _ = th_env
    text = _SSH + f'vpn_mode = "{mode}"\n' + _OPENVPN
    if openconnect:
        text += _VPN
    if tailnet:
        text += _TAILNET
    _configure(env, text)
    _os_release(loopback_holder("lab"), "ID=debian\n")

    report = _doctor(run_th, 0, namespace="office" if mode == "namespace" else None)
    client, holder = report["data"]["places"]
    expected_client = ["ssh", "openconnect-sso"] if openconnect else ["ssh"]
    assert list(_programs(client)) == expected_client
    programs = _programs(holder)
    expected_holder = {"python3", "openvpn"}
    if openconnect:
        expected_holder.add("openconnect")
    if mode == "system":
        expected_holder.update(("ip", "sudo"))
        if openconnect:
            expected_holder.update(("vpn-slice", "dig"))
    if tailnet:
        expected_holder.add("tailscale")
    assert programs.keys() == expected_holder
    assert len(holder["programs"]) == len(expected_holder)
    assert programs["openvpn"] == {
        "name": "openvpn",
        "required": True,
        "found": True,
        "version": "2.6.14",
        "minimum": "2.6",
        "known_good": "2.6.14",
        "install": "sudo apt install openvpn" if mode == "system" else None,
    }


@pytest.mark.parametrize("mode", ["system", "namespace"])
@pytest.mark.parametrize(
    "system, install",
    [("alpine", "sudo apk add openvpn"), ("debian", "sudo apt install openvpn")],
)
def test_openvpn_below_minimum(
    th_env, run_th, state, loopback_holder, mode, system, install
):
    env, _ = th_env
    _configure(env, _SSH + f'vpn_mode = "{mode}"\n' + _OPENVPN)
    _os_release(loopback_holder("lab"), f"ID={system}\n")
    state.update(
        lambda data: data["replies"].update(
            {"openvpn --version": {"stdout": "OpenVPN 2.5.11 x86_64\n"}}
        )
    )
    report = _doctor(run_th, 1, namespace="office" if mode == "namespace" else None)
    assert report["problems"] == [
        {
            "code": "program-outdated",
            "message": "office needs openvpn 2.6 or newer (found 2.5.11).",
            "fix": install if mode == "system" else _OPENVPN_HOME_FIX,
        }
    ]


def test_openvpn_namespace_unavailable(th_env, run_th, state, loopback_holder):
    env, _ = th_env
    _configure(env, _SSH + 'vpn_mode = "namespace"\n' + _OPENVPN)
    loopback_holder("lab")
    capability = {"available": False, "reason": "tun-missing", "detail": "missing"}
    state.update(lambda data: data["replies"].update({"netns capability": capability}))

    report = _doctor(run_th, 1, namespace="office")
    assert report["data"]["places"][1]["namespace"] == capability
    assert [(p["code"], p["fix"]) for p in report["problems"]] == [
        (
            "namespace-unavailable",
            "Ask an administrator to load the tun module so that /dev/net/tun exists, "
            "or use another holder.",
        )
    ]


@pytest.mark.parametrize("mode", ["system", "namespace"])
def test_openvpn_lima_doctor(th_env, run_th, state, loopback_holder, mode):
    env, _ = th_env
    namespace = mode == "namespace"
    text = _OPENVPN + (_TAILNET if namespace else "")
    _configure(
        env,
        _LIMA
        + f'vpn_mode = "{mode}"\n'
        + text.replace('routes = ["office"]', 'routes = ["vm"]'),
    )
    _os_release(loopback_holder("vm"), "ID=alpine\n")
    assert run_th("ssh", "install").returncode == 0
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Running"}})
    )

    report = _doctor(run_th, 0, namespace="vm" if namespace else None)
    client, holder = report["data"]["places"]
    assert list(_programs(client)) == ["ssh", "limactl"]
    programs = _programs(holder)
    if namespace:
        assert holder["namespace"] == {
            "available": True,
            "reason": None,
            "detail": None,
        }
        assert list(programs) == ["python3", "openvpn", "nft", "tailscale"]
    else:
        assert list(programs) == ["python3", "openvpn", "ip", "sudo", "nft"]
    assert programs["openvpn"]["install"] == (
        None if namespace else "sudo apk add openvpn"
    )
    assert programs["python3"]["install"] is None
    assert programs["nft"]["install"] is None
    assert programs["nft"]["found"]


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
                lab={command: {"stdout": json.dumps({"interface": 1})}}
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
    vpn_programs = ["python3", "openconnect", "vpn-slice", "dig", "ip", "sudo"]
    assert list(_programs(vm_place)) == [*vpn_programs, "nft"]
    assert list(_programs(office_place)) == [*vpn_programs, "tailscale"]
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


@pytest.mark.parametrize(
    "reason, fix",
    [
        (None, None),
        (
            "userns-denied",
            "Ask an administrator to allow unprivileged user namespaces "
            "(user.max_user_namespaces above 0; on Ubuntu 24.04 or later, "
            "kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.",
        ),
        (
            "tun-missing",
            "Ask an administrator to load the tun module so that /dev/net/tun exists, "
            "or use another holder.",
        ),
        (
            "tun-denied",
            "Ask an administrator to allow /dev/net/tun in user namespaces "
            "(mode 0666; on Ubuntu 24.04 or later, "
            "kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.",
        ),
        ("unsupported-platform", 'Use a Linux holder for vpn_mode = "namespace".'),
    ],
)
def test_namespace_doctor_capability(
    th_env, run_th, state, calls, loopback_holder, reason, fix
):
    env, _ = th_env
    _configure(env, _SSH + 'vpn_mode = "namespace"\n' + _VPN + _TAILNET)
    remote = loopback_holder("lab")
    capability = {
        "available": reason is None,
        "reason": reason,
        "detail": "test detail" if reason else None,
    }
    state.update(lambda data: data["replies"].update({"netns capability": capability}))
    assert all(
        (remote / "bin" / program).exists()
        for program in ("sudo", "vpn-slice", "ip", "dig")
    )
    reply = _doctor(run_th, int(reason is not None), namespace="office")
    place = reply["data"]["places"][1]
    assert place["namespace"] == capability
    programs = _programs(place)
    assert set(programs) == {"python3", "openconnect", "tailscale"}
    assert {
        name for name, row in programs.items() if row["install"] is not None
    } == set()
    assert programs["tailscale"]["version"] == "1.2.3"
    assert reply["problems"] == (
        [
            {
                "code": "namespace-unavailable",
                "message": f"office cannot use namespace mode: {reason} (test detail).",
                "fix": fix,
            }
        ]
        if reason
        else []
    )
    human = run_th("doctor")
    assert human.returncode == int(reason is not None)
    status = "available" if reason is None else f"unavailable ({reason})"
    assert f"office namespace mode: {status}" in human.stdout.splitlines()
    assert {c["program"] for c in calls()}.isdisjoint(
        {"sudo", "vpn-slice", "ip", "dig", "python3"}
    )
    assert not paths.ssh_control_dir(env).exists()


def test_namespace_doctor_without_vpn_has_no_vpn_requirements(
    th_env, run_th, state, loopback_holder
):
    env, _ = th_env
    _configure(env, _SSH + 'vpn_mode = "namespace"\n')
    remote = loopback_holder("lab")
    (remote / "bin/openconnect").unlink()
    capability = {"available": False, "reason": "tun-missing", "detail": "missing"}
    state.update(lambda data: data["replies"].update({"netns capability": capability}))
    report = _doctor(run_th, 0, namespace="office")
    assert report["data"]["places"][1]["programs"] == []
    assert report["data"]["places"][1]["namespace"] == capability


def _script_hello(state, *, version):
    command = shlex.join(
        ["exec", "/bin/sh", "-c", interface._LAUNCHER, "tunnelholder", "agent", "hello"]
    )
    hello = {
        "interface": interface.INTERFACE_VERSION,
        "python": version,
        "system": {"id": "debian", "id_like": [], "platform": "Linux"},
    }
    state.update(
        lambda data: data["hosts"]["lab"].update(
            {command: {"stdout": json.dumps(hello)}}
        )
    )


def test_ssh_doctor_uses_the_archive_python(
    th_env, run_th, state, calls, loopback_holder
):
    env, _ = th_env
    _configure(env, _SSH + _VPN)
    loopback_holder("lab")
    _script_hello(state, version="3.12.1")
    state.update(
        lambda data: data["replies"].update(
            {"python3 --version": {"stdout": "Python 3.9.0\n"}}
        )
    )
    report = _doctor(run_th, 0)
    assert _programs(report["data"]["places"][1])["python3"]["version"] == "3.12.1"
    assert any(
        c["program"] == "python3" and c["args"] == ["--version"] for c in calls()
    )


def test_namespace_doctor_fixes_for_its_required_programs(
    th_env, run_th, state, loopback_holder
):
    env, _ = th_env
    _configure(env, _SSH + 'vpn_mode = "namespace"\n' + _VPN + _OPENVPN)
    remote = loopback_holder("lab")
    (remote / "bin/openconnect").unlink()
    (remote / "bin/openvpn").unlink()
    _script_hello(state, version="3.10.1")
    report = _doctor(run_th, 1, namespace="office")
    assert [(p["code"], p["fix"]) for p in report["problems"]] == [
        (
            "program-outdated",
            "Install Python 3.11 or newer under the home directory, for example with "
            "uv python install 3.12, then run th holder provision office.",
        ),
        (
            "program-missing",
            "Install openconnect under the home directory; see the holders page.",
        ),
        ("program-missing", _OPENVPN_HOME_FIX),
    ]


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="a local namespace-mode holder needs a Linux client",
)
def test_local_namespace_doctor_uses_the_archive_python(th_env, run_th, calls):
    env, _ = th_env
    _configure(env, '[holder.office]\nkind = "local"\nvpn_mode = "namespace"\n' + _VPN)
    report = _doctor(run_th, 0, namespace="office")
    programs = _programs(report["data"]["places"][1])
    assert set(programs) == {"python3", "openconnect"}
    assert programs["python3"]["found"]
    assert programs["python3"]["version"] == sys.version.split()[0]
    assert {c["program"] for c in calls()}.isdisjoint(
        {"sudo", "vpn-slice", "ip", "dig", "python3"}
    )


def test_doctor_config_error(th_env, run_th, calls):
    env, _ = th_env
    _configure(env, "unclosed = [")
    result = run_th("doctor", "--json")
    assert result.returncode == 2
    reply = json.loads(result.stdout)
    assert reply["ok"] is False
    assert reply["problems"]
    assert calls() == []
