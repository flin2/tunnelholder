import json
import shutil
import socket
import subprocess
import time
from datetime import datetime, timedelta

import pytest
from standins.driver import State

from tunnelholder import __version__, paths
from tunnelholder.holder import records

_FIELDS = {
    "holders": {"name", "kind", "state", "version", "interface"},
    "tunnels": {
        "name",
        "kind",
        "holder",
        "state",
        "expected",
        "interface",
        "since",
        "path",
        "region",
        "traffic",
        "destinations",
    },
    "routes": {"alias", "destination", "via", "master", "connection", "pid", "age"},
    "keys": {"name", "fingerprint", "agent", "authorized"},
}


def _write_config(env, text):
    path = paths.config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _report(result, exit_code=0):
    assert result.returncode == exit_code, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert set(report) == {"command", "tunnelholder", "ok", "data", "problems"}
    assert report["command"] == "status"
    assert report["tunnelholder"] == __version__
    assert report["ok"] is (exit_code == 0)
    assert bool(report["problems"]) is (exit_code != 0)
    for problem in report["problems"]:
        assert set(problem) == {"code", "message", "fix"}
        assert all(problem.values())
    data = report["data"]
    assert data.keys() == _FIELDS.keys()
    for kind, fields in _FIELDS.items():
        assert isinstance(data[kind], list)
        assert all(row.keys() == fields for row in data[kind])
    return data


def _record(env, holder, pid):
    executable = (holder / "bin/openconnect").resolve()
    pid_file = holder / "campus.pid"
    proc = holder / "proc" / str(pid)
    proc.mkdir()
    fields = [str(pid), "(openconnect)", "S", *(["0"] * 18), "12345"]
    (proc / "stat").write_text(" ".join(fields), encoding="ascii")
    (proc / "exe").symlink_to(executable)
    (proc / "cmdline").write_bytes(
        f"{executable}\0--interface\0camp0\0--pid-file\0{pid_file}\0".encode()
    )
    holder_env = {
        **env,
        "HOME": str(holder),
        "XDG_STATE_HOME": str(holder / ".local/state"),
    }
    record = records.make_record(
        {"name": "campus"},
        pid=pid,
        executable=executable,
        interface="camp0",
        pid_file=pid_file,
        log=holder / "campus.log",
        user="alice",
        client="test",
        env=holder_env,
    )
    records.write(record, holder_env)
    return record


def test_status_reports_observations_without_starting_anything(
    th_env, loopback_holder, run_th, state, calls
):
    env, _ = th_env
    holder = loopback_holder("vm")
    record = _record(env, holder, 1000)
    state.update(
        lambda data: data.update(
            instances={"th-vm": {"status": "Running"}, "th-lab": {"status": "Stopped"}},
            backend_state="NeedsLogin",
            interfaces={"camp0": "UP"},
            routes={"127.0.0.1": "dev camp0", "default": "dev eth0"},
            masters={"cluster-vm": 1200},
        )
    )
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server_port = server.getsockname()[1]
        _write_config(
            env,
            f"""
default_holder = "vm"

[holder.vm]
kind = "lima"
ssh_port = 2223

[holder.lab]
kind = "lima"
ssh_port = 2224

[holder.office]
kind = "ssh"
ssh = "alice@office.example.org"

[holder.missing]
kind = "lima"
ssh_port = 2225

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"

[tunnel.lab]
kind = "anyconnect"
server = "vpn.example.org"

[tunnel.tailnet]
kind = "tailscale"

[destination.cluster]
host = "127.0.0.1"
port = {server.getsockname()[1]}
tunnel = "campus"
routes = ["vm", "lab", "office", "missing"]
master = true

[destination.store]
host = "127.0.0.1"
port = {server.getsockname()[1]}
tunnel = "lab"
routes = ["vm"]

[destination.office]
host = "100.64.0.10"
tunnel = "tailnet"
routes = ["vm"]
""",
        )
        installed = run_th("ssh", "install")
        assert installed.returncode == 0, installed.stderr
        before = len(calls())
        data = _report(run_th("status", "--json"))
        human = run_th("status")
    assert human.returncode == 0, human.stderr
    assert "Holder lab: stopped" in human.stdout
    assert "Holder office: unreachable" in human.stdout
    assert "Tunnel tailnet on vm: down (NeedsLogin)" in human.stdout
    holders = {row["name"]: row for row in data["holders"]}
    assert holders["vm"] == {
        "name": "vm",
        "kind": "lima",
        "state": "running",
        "version": __version__,
        "interface": 3,
    }
    assert {name: holders[name]["state"] for name in ("lab", "office", "missing")} == {
        "lab": "stopped",
        "office": "unreachable",
        "missing": "missing",
    }
    tunnels = {(row["name"], row["holder"]): row for row in data["tunnels"]}
    campus = tunnels["campus", "vm"]
    assert campus == {
        "name": "campus",
        "kind": "anyconnect",
        "holder": "vm",
        "state": "up",
        "expected": True,
        "interface": "camp0",
        "since": record["started"],
        "path": None,
        "region": None,
        "traffic": "confirmed",
        "destinations": [
            {
                "name": "cluster",
                "host": "127.0.0.1",
                "port": server_port,
                "optional": False,
                "result": "ok",
            }
        ],
    }
    # A tunnel that was not probed lists its destinations without a result.
    assert tunnels["lab", "vm"]["traffic"] is None
    assert [row["result"] for row in tunnels["lab", "vm"]["destinations"]] == [None]
    assert datetime.fromisoformat(campus["since"]).utcoffset() == timedelta(0)
    for name in ("lab", "office", "missing"):
        assert tunnels["campus", name]["state"] == "unknown"
    assert tunnels["lab", "vm"]["state"] == "down"
    assert tunnels["tailnet", "vm"]["state"] == "down"
    assert tunnels["tailnet", "vm"]["path"] == "unknown"
    routes = {row["alias"]: row for row in data["routes"]}
    assert routes["cluster-vm"] == {
        "alias": "cluster-vm",
        "destination": "cluster",
        "via": "vm",
        "master": True,
        "connection": "open",
        "pid": 1200,
        "age": 42,
    }
    assert routes["cluster-office"]["connection"] == "closed"
    assert {"vm", "lab", "missing"} <= routes.keys()

    observed_calls = calls()[before:]
    for call in observed_calls:
        program, args = call["program"], call["args"]
        assert program not in {"sudo", "openconnect"}
        assert program != "limactl" or "start" not in args
        assert program != "rc-service" or "start" not in args
        assert program != "tailscale" or "up" not in args
    sessions = [
        call["args"]
        for call in observed_calls
        if call["program"] == "ssh" and " agent " in call["args"][-1]
    ]
    assert len(sessions) == 8
    for args in sessions:
        assert {"ControlMaster=no", "BatchMode=yes", "ConnectTimeout=10"} <= set(args)
        assert args[-2] in {"vm", "alice@office.example.org"}
    assert (
        set(
            call["args"][-1]
            for call in observed_calls
            if call["program"] == "ssh" and "-O" in call["args"]
        )
        == routes.keys()
    )


def test_status_gives_interface_and_since_only_for_a_live_vpn(
    th_env, loopback_holder, run_th, state
):
    env, _ = th_env
    holder = loopback_holder("vm")
    _record(env, holder, 1000)
    # The record stays after its process has gone.
    shutil.rmtree(holder / "proc/1000")
    state.update(
        lambda data: data.update(
            instances={"th-vm": {"status": "Running"}},
            backend_state="Running",
            tailscale_status={
                "BackendState": "Running",
                "Self": {"DNSName": "desk-1.example.org."},
            },
            routes={"default": "dev eth0"},
        )
    )
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        _write_config(
            env,
            f"""
[holder.vm]
kind = "lima"
ssh_port = 2223

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"

[tunnel.tailnet]
kind = "tailscale"

[destination.cluster]
host = "127.0.0.2"
tunnel = "campus"
routes = ["vm"]

[destination.office]
host = "127.0.0.1"
port = {server.getsockname()[1]}
tunnel = "tailnet"
routes = ["vm"]
""",
        )
        installed = run_th("ssh", "install")
        assert installed.returncode == 0, installed.stderr
        data = _report(run_th("status", "--json"))
        human = run_th("status")
    tunnels = {row["name"]: row for row in data["tunnels"]}
    assert [
        {key: tunnels[name][key] for key in ("state", "interface", "since")}
        for name in ("campus", "tailnet")
    ] == [
        {"state": "down", "interface": None, "since": None},
        {"state": "up", "interface": None, "since": None},
    ]
    assert human.returncode == 0, human.stderr
    assert "Tunnel campus on vm: down\n" in human.stdout
    assert "Tunnel tailnet on vm: up (Running, device desk-1)\n" in human.stdout


@pytest.mark.parametrize("mode", ["system", "namespace"])
def test_openvpn_status_in_each_mode(th_env, loopback_holder, run_th, state, mode):
    env, _ = th_env
    holder = loopback_holder("office")
    holder_env = {
        **env,
        "HOME": str(holder),
        "XDG_STATE_HOME": str(holder / ".local/state"),
    }
    executable = (holder / "bin/openvpn").resolve()
    pid_file = holder / "campus.pid"
    host = "127.0.0.1"
    device = "th-campus"
    remote_state = State(state.root, holder)

    def establish(data):
        pid = remote_state.start_process(
            data, [str(executable), "--dev", device, "--writepid", str(pid_file)]
        )
        if mode == "system":
            data["interfaces"][device] = "UP"
            data["routes"].update({host: f"dev {device}", "default": "dev eth0"})
            return int(pid), None
        helper = remote_state.start_process(data, ["namespace-openvpn"])
        data["namespaces"][helper] = {
            "openconnect": pid,
            "device": device,
            "routes": {host: {"dev": device, "host": True}},
            "default": [],
        }
        return int(pid), {"pid": int(helper), "pid_start": helper}

    pid, helper = state.update(establish)
    record = records.make_record(
        {"name": "campus", "kind": "openvpn", "hosts": [host], "credentials": None},
        pid=pid,
        executable=executable,
        interface=device,
        pid_file=pid_file,
        log=holder / "campus.log",
        user="alice",
        client="test",
        mode=mode,
        helper=helper,
        addresses={host: [host]} if helper else None,
        request="a" * 24,
        env=holder_env,
    )
    records.write(record, holder_env)
    with socket.socket() as server:
        server.bind((host, 0))
        server.listen()
        _write_config(
            env,
            f"""
[holder.office]
kind = "ssh"
ssh = "office"
vpn_mode = "{mode}"

[tunnel.campus]
kind = "openvpn"
config = "/example/provider.ovpn"

[destination.cluster]
host = "{host}"
port = {server.getsockname()[1]}
tunnel = "campus"
routes = ["office"]
""",
        )
        data = _report(run_th("status", "--json"))
        status = run_th("status")
        tunnel_status = run_th("tunnel", "status", "campus")

    assert len(data["tunnels"]) == 1
    row = data["tunnels"][0]
    assert (row["kind"], row["state"], row["interface"], row["since"]) == (
        "openvpn",
        "up",
        device,
        record["started"],
    )
    detail = f"up via {device}" + (" (namespace)" if mode == "namespace" else "")
    for result, prefix in ((status, "Tunnel "), (tunnel_status, "")):
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert f"{prefix}campus on office: {detail}" in result.stdout.splitlines()


def test_status_observes_only_hello_on_interface_mismatch(
    th_env, loopback_holder, run_th, calls
):
    env, _ = th_env
    _write_config(env, '[holder.office]\nkind = "ssh"\nssh = "office"\n')
    holder = loopback_holder("office")
    agent = holder / ".local/bin/tunnelholder"
    agent.write_text(
        '#!/bin/sh\necho \'{"interface": 1, "version": "0.99"}\'\n',
        encoding="utf-8",
    )
    data = _report(run_th("status", "--json"))
    assert data["holders"] == [
        {
            "name": "office",
            "kind": "ssh",
            "state": "mismatch",
            "version": "0.99",
            "interface": 1,
        }
    ]
    assert all(not call["args"][-1].endswith("agent report") for call in calls())


@pytest.mark.parametrize(
    "tunnel_config",
    [
        'vpn_mode = "namespace"\n[tunnel.campus]\n'
        'kind = "anyconnect"\nserver = "vpn.example.edu"',
        '[tunnel.campus]\nkind = "tailscale"',
    ],
    ids=["vpn", "tailnet"],
)
def test_tunnel_status_asks_hello_when_the_holder_rejects_the_report(
    th_env, loopback_holder, run_th, calls, tunnel_config
):
    env, _ = th_env
    _write_config(
        env,
        """
[holder.office]
kind = "ssh"
ssh = "office"
"""
        + tunnel_config,
    )
    holder = loopback_holder("office")
    agent = holder / ".local/bin/tunnelholder"
    agent.write_text(
        """#!/bin/sh
if [ "$2" = "report" ]; then
    exit 2
fi
echo '{"interface": 1, "version": "0.99"}'
""",
        encoding="utf-8",
    )
    result = run_th("tunnel", "status", "campus")
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert "Holder 'office' does not speak interface 3." in result.stderr
    assert "It reports TunnelHolder 0.99, interface 1." in result.stderr
    assert "th holder provision office" in result.stderr.splitlines()
    assert "could not read tunnel status" not in result.stderr
    sessions = [
        call["args"]
        for call in calls()
        if call["program"] == "ssh" and call["args"][-1].split()[-2:-1] == ["agent"]
    ]
    assert [args[-1].split()[-1] for args in sessions] == ["report", "hello"]
    assert all(
        {"ControlMaster=no", "BatchMode=yes", "ConnectTimeout=10", "-T"} <= set(args)
        for args in sessions
    )


def test_status_with_nothing_to_observe_and_invalid_config(th_env, run_th):
    env, _ = th_env
    _write_config(env, "")
    data = _report(run_th("status", "--json"), exit_code=1)
    assert not any(data.values())
    _write_config(env, '[holder.office]\nkind = "invalid"\n')
    invalid = run_th("status", "--json")
    assert invalid.returncode == 2
    assert json.loads(invalid.stdout)["ok"] is False


def test_status_checks_the_agent_selected_for_the_key(th_env, run_th):
    env, home = th_env
    agent_socket = home / "agent.sock"
    _write_config(
        env,
        f"""
[ssh]
identity_agent = "{agent_socket}"

[destination.office]
host = "office.example.org"
key = "research"

[key.research]
file = "~/.ssh/research"
""",
    )
    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    programs = {
        name: shutil.which(name) for name in ("ssh-agent", "ssh-add", "ssh-keygen")
    }
    assert all(programs.values())
    for name in ("ssh-add", "ssh-keygen"):
        (home / "bin" / name).symlink_to(programs[name])
    # The configured socket must win over the environment default.
    env["SSH_AUTH_SOCK"] = str(home / "unused.sock")
    agent_env = {
        **env,
        "SSH_AUTH_SOCK": str(agent_socket),
        "SSH_ASKPASS_REQUIRE": "never",
    }
    key = home / ".ssh/research"

    def local(name, *args):
        return subprocess.run(
            [programs[name], *args],
            env=agent_env,
            input="",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        ).stdout

    local("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    fingerprint = local("ssh-keygen", "-E", "sha256", "-lf", key.with_suffix(".pub"))
    with subprocess.Popen(
        [programs["ssh-agent"], "-D", "-a", agent_socket],
        env=agent_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            deadline = time.monotonic() + 5
            while not agent_socket.is_socket():
                if agent.poll() is not None:
                    pytest.fail(agent.communicate()[1].decode())
                if time.monotonic() >= deadline:
                    pytest.fail("ssh-agent did not open its test socket")
                time.sleep(0.01)
            local("ssh-add", key)
            assert _report(run_th("status", "--json"))["keys"] == [
                {
                    "name": "research",
                    "fingerprint": fingerprint.split()[1],
                    "agent": str(agent_socket),
                    "authorized": True,
                }
            ]
            local("ssh-add", "-D")
            assert _report(run_th("status", "--json"))["keys"][0]["authorized"] is False
        finally:
            if agent.poll() is None:
                agent.terminate()
                try:
                    agent.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    agent.kill()
