import json
from collections import Counter

import pytest

from tunnelholder import cli, paths
from tunnelholder.holder import interface


def _configure(env, text):
    path = paths.config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _actions(stdout):
    rows, _, actions = stdout.partition("\nSuggested actions\n")
    return rows, actions.splitlines()


def _signatures(calls):
    return Counter((call["program"], tuple(call["args"])) for call in calls)


def test_status_guidance_uses_existing_observations(
    th_env, loopback_holder, run_th, state, calls
):
    env, _ = th_env
    loopback_holder("vm")
    old = loopback_holder("old.example.org")
    agent = old / ".local/bin/tunnelholder"
    agent.write_text(
        """#!/bin/sh
echo '{"interface": 1, "version": "0.1"}'
""",
        encoding="utf-8",
    )
    state.update(
        lambda data: data.update(
            instances={
                "th-vm": {"status": "Running"},
                "th-lab": {"status": "Stopped"},
                "th-shadow": {"status": "Running"},
            },
            backend_state="NeedsLogin",
            masters={"open": 1200},
        )
    )
    _configure(
        env,
        """
default_holder = "vm"

[holder.vm]
kind = "lima"
ssh_port = 2223

[holder.lab]
kind = "lima"
ssh_port = 2224

[holder.missing]
kind = "lima"
ssh_port = 2225

[holder.shadow]
kind = "lima"
ssh_port = 2226

[holder.remote]
kind = "ssh"
ssh = "alice@remote.example.org"

[holder.old]
kind = "ssh"
ssh = "old.example.org"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.org"

[tunnel.unassigned]
kind = "anyconnect"
server = "unused.example.org"

[tunnel.tailnet]
kind = "tailscale"

[destination.service]
host = "service.example.org"
tunnel = "campus"
routes = ["vm", "lab", "missing", "shadow", "remote", "old"]
master = false

[destination.open]
host = "open.example.org"
master = true

[destination.closed]
host = "closed.example.org"
master = true
key = "research"

[destination.second]
host = "second.example.org"
master = true

[key.research]
file = "~/.ssh/research"
""",
    )
    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    ssh_config = paths.ssh_config_path(env)
    ssh_config.write_text(
        "Host shadow\n    Port 9999\n\nHost *\n"
        + ssh_config.read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    before = len(calls())
    plain = run_th("status")
    assert plain.returncode == 0, plain.stderr
    assert not plain.stderr
    rows, actions = _actions(plain.stdout)
    plain_calls = calls()[before:]
    structured = run_th("status", "--json")
    assert structured.returncode == 0, structured.stderr
    assert not structured.stderr
    assert _signatures(calls()[before + len(plain_calls) :]) == _signatures(plain_calls)
    assert "Suggested actions" not in structured.stdout
    data = json.loads(structured.stdout)["data"]
    assert data.keys() == {"holders", "tunnels", "routes", "keys"}

    assert "Holder shadow: unreachable" in rows.splitlines()
    assert "Tunnel campus on lab: unknown" in rows.splitlines()
    assert "Tunnel campus on vm: down" in rows.splitlines()
    assert "Tunnel unassigned on vm: down" in rows.splitlines()
    assert "Tunnel tailnet on vm: down (NeedsLogin)" in rows.splitlines()
    assert "Key research: not authorized" in rows.splitlines()
    assert actions == [
        "  th holder start lab",
        "  th holder create missing",
        "  th ssh install",
        "  ssh -- alice@remote.example.org true",
        "  th holder provision old",
        "  th tunnel up campus --on vm",
        "  th tunnel up tailnet --on vm",
        "  th master up closed second",
        "  th key unlock research",
    ]


@pytest.mark.parametrize("backend", ["NeedsLogin", "NeedsMachineAuth", "Running"])
def test_status_guides_user_managed_tailnets(th_env, run_th, state, calls, backend):
    env, _ = th_env
    _configure(
        env,
        """
default_holder = "local"

[holder.local]
kind = "local"

[tunnel.tailnet]
kind = "tailscale"
device = "desired-{holder}"
""",
    )
    state.update(
        lambda data: data.update(
            backend_state=backend,
            tailscale_status={"Self": {"DNSName": "device.tailnet.example."}},
        )
    )
    result = run_th("status")
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    rows, actions = _actions(result.stdout)
    if backend == "Running":
        assert rows.endswith("Tunnel tailnet on local: up (Running, device device)\n")
        assert not actions
    else:
        assert (
            f"Tunnel tailnet on local: down ({backend}, device device)"
            in rows.splitlines()
        )
        if backend == "NeedsLogin":
            assert actions == [
                "  On holder 'local', run sudo tailscale up --hostname=desired-local "
                "--accept-dns=false --accept-routes=false --advertise-routes= "
                "--advertise-exit-node=false --exit-node= --ssh=false"
            ]
        else:
            assert actions == [
                "  Approve device 'device' on holder 'local' in the tailnet "
                "admin console."
            ]
    assert [call["args"] for call in calls() if call["program"] == "tailscale"] == [
        ["status", "--json"]
    ]


@pytest.mark.parametrize(
    "reply, optional, traffic, result, guided",
    [
        ({"ok": False}, False, ", traffic not confirmed", "no response", True),
        ({"ok": False}, True, ", traffic not confirmed", "no response", False),
        ({"ok": False, "refused": True}, False, "", "refused", False),
    ],
    ids=["silent", "optional", "refused"],
)
def test_status_reports_an_unreachable_destination_beside_its_tunnel(
    th_env, monkeypatch, capsys, reply, optional, traffic, result, guided
):
    env, _ = th_env
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    def session(config, holder, verb, *, payload=None, **options):
        if verb == "hello":
            return 0, {"interface": interface.INTERFACE_VERSION}
        if payload["sections"] == ["tailnet"]:
            return 0, {
                "tailnet": {"backend_state": "Running", "device": None, "paths": {}}
            }
        assert payload["sections"] == ["probes"]
        return 0, {"probes": [{"host": "service.example.org", "port": 22, **reply}]}

    monkeypatch.setattr(interface, "run_session", session)
    _configure(
        env,
        f"""
[holder.local]
kind = "local"

[tunnel.tailnet]
kind = "tailscale"

[destination.service]
host = "service.example.org"
tunnel = "tailnet"
routes = ["local"]
master = false
optional = {str(optional).lower()}
""",
    )
    assert cli.main(["status"]) == 0
    printed = capsys.readouterr()
    assert not printed.err
    if guided:
        rows, actions = _actions(printed.out)
        assert actions == ["  th tunnel status tailnet --on local"]
    else:
        rows = printed.out
        assert "Suggested actions" not in rows
    lines = rows.splitlines()
    tunnel = lines.index(f"Tunnel tailnet on local: up (Running){traffic}")
    assert lines[tunnel + 1] == (
        f"  Destination service (service.example.org:22): {result}"
    )
