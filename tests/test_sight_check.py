import json
import shlex
import shutil
import socket
import subprocess
import time
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.config.model import SSH, Config, Destination
from tunnelholder.errors import Problem
from tunnelholder.holder import interface, records
from tunnelholder.sight import check, status
from tunnelholder.tunnel import openconnect
from tunnelholder.tunnel.probes import row as probe_row

_GROUPS = (
    "aliases",
    "holders",
    "tunnels",
    "routing",
    "probes",
    "connections",
    "keys",
    "logins",
)
_LIMA = """
[holder.vm]
kind = "lima"
ssh_port = 2223
"""
_SSH = """
[holder.office]
kind = "ssh"
ssh = "alice@office.example.org"
"""


def _configure(env, run_th, text):
    config = paths.config_path(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(text, encoding="utf-8")
    result = run_th("ssh", "install")
    assert result.returncode == 0, result.stderr


def _reply(result, exit_code=0):
    assert result.returncode == exit_code, (result.stdout, result.stderr)
    reply = json.loads(result.stdout)
    assert reply.keys() == {"tunnelholder", "command", "ok", "data", "problems"}
    assert reply["command"] == "check"
    assert reply["tunnelholder"] == __version__
    assert reply["ok"] is (exit_code == 0)
    assert reply["data"].keys() == {"checks"}
    rows = reply["data"]["checks"]
    assert rows == sorted(rows, key=lambda row: _GROUPS.index(row["group"]))
    for row in rows:
        assert row.keys() == {"group", "subject", "result", "detail"}
        assert row["result"] in {"ok", "fail", "skipped"}
        assert row["subject"] and row["detail"]
    for problem in reply["problems"]:
        assert problem.keys() == {"code", "message", "fix"}
        assert all(problem.values())
    if exit_code != 2:
        failed = [row for row in rows if row["result"] == "fail"]
        assert [row["detail"] for row in failed] == [
            p["message"] for p in reply["problems"]
        ]
        if failed:
            group = failed[0]["group"]
            for row in rows:
                if _GROUPS.index(row["group"]) > _GROUPS.index(group):
                    assert row["result"] == "skipped"
    return reply


def _check(run_th, *args, failure=None):
    reply = _reply(run_th("check", *args, "--json"), 1 if failure else 0)
    assert [(p["code"], p["fix"]) for p in reply["problems"]] == (
        [failure] if failure else []
    )
    return reply["data"]["checks"]


def _ssh_sessions(calls):
    # A test may open a shared connection with th master up (-M) beforehand.
    return [
        call["args"]
        for call in calls
        if call["program"] == "ssh"
        and not {"-G", "-O", "-M"}.intersection(call["args"])
    ]


@pytest.fixture(autouse=True)
def assert_read_only(calls):
    yield
    for call in calls():
        program, args = call["program"], call["args"]
        assert program not in {
            "sudo",
            "openconnect",
            "openvpn",
            "openconnect-sso",
            "gp-saml-gui",
        }
        assert program != "limactl" or "start" not in args
        assert program != "rc-service" or "start" not in args
        assert program != "tailscale" or "up" not in args
    for args in _ssh_sessions(calls()):
        assert {"ControlMaster=no", "BatchMode=yes"} <= set(args)
        if " agent " in args[-1]:
            assert "ConnectTimeout=10" in args
        else:
            assert args[-8:] == [
                "-o",
                "BatchMode=yes",
                "-o",
                "ControlMaster=no",
                "-o",
                "ConnectTimeout=20",
                args[-2],
                "true",
            ]


@pytest.fixture
def listening_port():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        yield server.getsockname()[1]


def _record(env, holder, hosts, *, kind="anyconnect"):
    openvpn = kind == "openvpn"
    program = "openvpn" if openvpn else "openconnect"
    device_option, pid_option = (
        ("--dev", "--writepid") if openvpn else ("--interface", "--pid-file")
    )
    executable = (holder / "bin" / program).resolve()
    pid_file = holder / "campus.pid"
    proc = holder / "proc/1000"
    proc.mkdir()
    fields = ["1000", f"({program})", "S", *(["0"] * 18), "12345"]
    (proc / "stat").write_text(" ".join(fields), encoding="ascii")
    (proc / "exe").symlink_to(executable)
    (proc / "cmdline").write_bytes(
        f"{executable}\0{device_option}\0camp0\0{pid_option}\0{pid_file}\0".encode()
    )
    holder_env = {
        **env,
        "HOME": str(holder),
        "XDG_STATE_HOME": str(holder / ".local/state"),
    }
    record = records.make_record(
        {"name": "campus", "hosts": hosts, "kind": kind},
        pid=1000,
        executable=executable,
        interface="camp0",
        pid_file=pid_file,
        log=holder / "campus.log",
        user="alice",
        client="test",
        request="a" * 24 if openvpn else None,
        env=holder_env,
    )
    records.write(record, holder_env)


@pytest.fixture
def vpn(th_env, run_th, state, loopback_holder, listening_port):
    env, _ = th_env
    holder = loopback_holder("vm")

    def configure(
        *,
        carried=True,
        device="camp0",
        default="dev eth0",
        running=True,
        routes=("vm",),
        kind="anyconnect",
    ):
        source = (
            'config = "/example/provider.ovpn"'
            if kind == "openvpn"
            else 'server = "vpn.example.edu"'
        )
        _configure(
            env,
            run_th,
            f"""
{_LIMA}
[tunnel.campus]
kind = "{kind}"
{source}
interface = "camp0"

[destination.cluster]
host = "127.0.0.1"
port = {listening_port}
routes = {json.dumps(list(routes))}
tunnel = "campus"
master = true
""",
        )
        if running:
            _record(env, holder, ["127.0.0.1"] if carried else ["127.0.0.2"], kind=kind)

        def setup(data):
            data["instances"]["th-vm"] = {"status": "Running"}
            data["interfaces"]["camp0"] = "UP"
            data["routes"].update({"127.0.0.1": f"dev {device}", "default": default})
            data["masters"]["cluster-vm"] = 1200
            data["hosts"]["cluster-vm"] = {"true": {}}
            data["hosts"]["cluster"] = {"true": {}}

        state.update(setup)

    return configure


@pytest.mark.parametrize("override", ["HostName wrong.example.org", "ProxyJump lab"])
def test_alias_mismatch_precedes_any_connection(th_env, run_th, calls, override, vpn):
    env, _ = th_env
    vpn()
    include = paths.ssh_include_path(env)
    config = paths.ssh_config_path(env)
    config.write_text(
        f"Host cluster-vm\n    {override}\nHost *\n"
        f"    Include {shlex.quote(str(include))}\n",
        encoding="utf-8",
    )
    rows = _check(run_th, "cluster", failure=("alias-mismatch", "th ssh check"))
    assert [(r["subject"], r["result"]) for r in rows if r["group"] == "aliases"] == [
        ("vm", "ok"),
        ("cluster-vm", "fail"),
    ]
    assert not _ssh_sessions(calls())
    assert not [call for call in calls() if call["program"] == "limactl"]


@pytest.mark.parametrize("override", [None, "ProxyJump wrong", "ProxyCommand other"])
def test_checks_relay_alias_before_contacting_holder(th_env, run_th, calls, override):
    env, _ = th_env
    _configure(
        env,
        run_th,
        _SSH.replace('kind = "ssh"', 'kind = "ssh"\nvpn_mode = "namespace"')
        + """
[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "login.example.edu"
tunnel = "campus"
routes = ["office"]
""",
    )
    if override is None:
        rows = _check(
            run_th,
            failure=("holder-unreachable", "ssh -- alice@office.example.org true"),
        )
        expected = "ok"
    else:
        include = shlex.quote(str(paths.ssh_include_path(env)))
        paths.ssh_config_path(env).write_text(
            f"Host cluster-office\n    {override}\nHost *\n    Include {include}\n",
            encoding="utf-8",
        )
        rows = _check(run_th, failure=("alias-mismatch", "th ssh check"))
        assert not _ssh_sessions(calls())
        expected = "fail"
    assert [(r["subject"], r["result"]) for r in rows if r["group"] == "aliases"] == [
        ("cluster-office", expected)
    ]


def test_unreachable_holder_is_asked_once(th_env, run_th, calls, listening_port):
    env, _ = th_env
    _configure(
        env,
        run_th,
        f"""
{_SSH}
[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "127.0.0.1"
port = {listening_port}
tunnel = "campus"
routes = ["office"]
master = true
key = "research"

[key.research]
file = "~/.ssh/research"
""",
    )
    rows = _check(
        run_th, failure=("holder-unreachable", "ssh -- alice@office.example.org true")
    )
    assert {row["group"] for row in rows} == set(_GROUPS)
    sessions = _ssh_sessions(calls())
    assert len(sessions) == 1
    assert sessions[0][-2] == "alice@office.example.org"
    assert sessions[0][-1].endswith("agent hello")


@pytest.mark.parametrize(
    ("state_name", "code", "fix"),
    [
        (None, "holder-missing", "th holder create vm"),
        ("Stopped", "holder-stopped", "th holder start vm"),
    ],
)
def test_lima_not_running_is_never_contacted(
    th_env, run_th, state, calls, state_name, code, fix
):
    env, _ = th_env
    _configure(env, run_th, _LIMA)
    if state_name is not None:
        state.update(
            lambda data: data["instances"].update({"th-vm": {"status": state_name}})
        )
    _check(run_th, "vm", failure=(code, fix))
    assert not _ssh_sessions(calls())


@pytest.mark.parametrize(
    ("installed", "code", "fix"),
    [
        (True, "holder-version", "th holder provision office"),
        (False, "holder-missing", "th holder provision office"),
    ],
)
def test_holder_interface_errors(
    th_env, run_th, loopback_holder, calls, installed, code, fix
):
    env, _ = th_env
    _configure(env, run_th, _SSH)
    holder = loopback_holder("office.example.org", installed=installed)
    if installed:
        (holder / ".local/bin/tunnelholder").write_text(
            '#!/bin/sh\nprintf \'%s\\n\' \'{"interface":1,"version":"0.99"}\'\n',
            encoding="utf-8",
        )
    _check(run_th, "office", failure=(code, fix))
    assert len(_ssh_sessions(calls())) == 1


@pytest.mark.parametrize("kind", ["anyconnect", "openvpn"])
@pytest.mark.parametrize(
    ("changes", "code", "fix"),
    [
        ({"running": False}, "tunnel-down", "th tunnel up campus --on vm"),
        (
            {"carried": False},
            "tunnel-not-carried",
            "th tunnel up campus --on vm --replace",
        ),
        (
            {"device": "eth1"},
            "route-wrong-interface",
            "th tunnel up campus --on vm --replace",
        ),
        (
            {"default": "dev eth0\n    nexthop via 127.0.0.2 dev camp0 weight 1"},
            "default-route-on-tunnel",
            "th tunnel up campus --on vm --replace",
        ),
    ],
)
def test_vpn_health_and_routing(run_th, calls, vpn, changes, code, fix, kind):
    vpn(**changes, kind=kind)
    if kind == "openvpn" and code != "tunnel-down":
        fix = "Run th tunnel down campus --on vm, then th tunnel up campus --on vm."
    _check(run_th, failure=(code, fix))
    reports = [
        args for args in _ssh_sessions(calls()) if args[-1].endswith("agent report")
    ]
    assert len(reports) == (1 if code == "tunnel-down" else 2)
    commands = [call["args"] for call in calls() if call["program"] == "ip"]
    assert (["-4", "route", "show", "0.0.0.0/0"] in commands) is (code != "tunnel-down")


@pytest.mark.parametrize("kind", ["openvpn", "anyconnect", "globalprotect"])
@pytest.mark.parametrize("command", ["status", "check"])
def test_system_vpn_probes_use_the_routed_addresses(th_env, monkeypatch, kind, command):
    env, _ = th_env
    host = "cluster.example.org"
    vpn, uplink = "127.0.0.1", "127.0.0.2"
    source = (
        'config = "/example/provider.ovpn"'
        if kind == "openvpn"
        else 'server = "vpn.example.org"'
    )
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)
    path.write_text(
        f"""
[holder.lab]
kind = "local"
[tunnel.campus]
kind = "{kind}"
{source}
[destination.cluster]
host = "{host}"
tunnel = "campus"
routes = ["lab"]
""",
        encoding="utf-8",
    )
    config = load_config(path, env=env)
    entry = {
        "name": "campus",
        "mode": "system",
        "process": "running",
        "interface_present": True,
        "record": {
            "definition": {"kind": kind, "hosts": [host]},
            "interface": "camp0",
            "started": 1,
        },
    }
    answers, attempted = [vpn, uplink], []

    def session(config, holder, verb, *, payload=None, **options):
        if verb == "hello":
            assert command == "status"
            assert options["timeout"] == 20
            return 0, {"interface": interface.INTERFACE_VERSION}
        assert verb == "report"
        combined = payload["sections"] == ["routes", "probes"]
        assert options["timeout"] == (40 if command == "check" and combined else 20)
        body = json.loads(json.dumps(payload))
        reply = {}
        monkeypatch.setattr(interface, "_message", lambda *fields: body)
        monkeypatch.setattr(interface, "_reply", reply.update)
        interface.report(SimpleNamespace(env=env))
        return 0, reply

    def connect(endpoint, *, timeout):
        attempted.append(endpoint)
        if endpoint[0] == vpn:
            raise ConnectionRefusedError
        return nullcontext()

    monkeypatch.setattr(interface, "run_session", session)
    monkeypatch.setattr(interface, "report_tunnels", lambda *args: [entry])
    monkeypatch.setattr(check, "_alias", lambda *args: "ok")
    monkeypatch.setattr(check, "_holder", lambda *args: "ok")
    monkeypatch.setattr(openconnect, "_addresses", lambda *args: (answers.pop(0),))
    monkeypatch.setattr(openconnect, "_default_devices", lambda env: ["eth0"])
    monkeypatch.setattr(
        openconnect, "_route", lambda addr, env: "camp0" if addr == vpn else "eth0"
    )
    monkeypatch.setattr(socket, "create_connection", connect)

    if command == "status":
        data, _, observed = status.collect_status(config, env)
        assert observed
        tunnel = data["tunnels"][0]
        # A refusal is an answer, so it proves that the tunnel carries traffic.
        assert (tunnel["state"], tunnel["traffic"]) == ("up", "confirmed")
        assert [row["result"] for row in tunnel["destinations"]] == ["refused"]
        assert attempted == [(vpn, 22)]
        return

    def failure(addresses):
        answers[:] = addresses
        attempted.clear()
        data, problems = check.inspect(config, env, [], no_login=True)
        assert data["checks"][-1]["detail"] == "An earlier group failed."
        return [p.code for p in problems]

    assert failure([vpn, vpn]) == ["probe-failed"]
    assert attempted == [(vpn, 22)]
    assert failure([uplink]) == ["route-wrong-interface"]
    assert not attempted
    assert failure([vpn, uplink]) == ["route-wrong-interface"]
    defaults = iter([["eth0"], ["camp0"]])
    monkeypatch.setattr(openconnect, "_default_devices", lambda env: next(defaults))
    assert failure([vpn, vpn]) == ["default-route-on-tunnel"]


def test_healthy_vpn_checks_and_uses_the_real_routes_report(run_th, calls, vpn):
    vpn()
    rows = _check(run_th)
    assert [row["group"] for row in rows] == [
        "aliases",
        "aliases",
        "holders",
        "tunnels",
        "routing",
        "routing",
        "probes",
        "connections",
        "logins",
    ]
    assert all(row["result"] == "ok" for row in rows)
    assert ["-4", "route", "show", "0.0.0.0/0"] in [
        call["args"] for call in calls() if call["program"] == "ip"
    ]


@pytest.mark.parametrize("backend", ["Running", "NeedsLogin"])
def test_tailnet_requires_running_backend_and_answering_port(
    th_env, run_th, state, loopback_holder, backend
):
    env, _ = th_env
    loopback_holder("office.example.org")
    _configure(
        env,
        run_th,
        f"""
{_SSH}
[tunnel.tailnet]
kind = "tailscale"

[destination.cluster]
host = "127.0.0.1"
port = 1
tunnel = "tailnet"
routes = ["office"]
""",
    )
    state.update(lambda data: data.update(backend_state=backend))
    if backend == "NeedsLogin":
        _check(
            run_th, failure=("tailnet-not-running", "th tunnel up tailnet --on office")
        )
    else:
        _check(
            run_th,
            failure=(
                "probe-failed",
                "Check that 127.0.0.1 accepts TCP connections on port 1 "
                "from holder office.",
            ),
        )


def test_required_master_is_checked_by_alias(run_th, state, calls, vpn):
    vpn()
    state.update(lambda data: data["masters"].clear())
    _check(run_th, failure=("connection-closed", "th master up cluster-vm"))
    assert [
        call["args"][-1]
        for call in calls()
        if call["program"] == "ssh" and "-O" in call["args"]
    ] == ["cluster-vm"]


def test_master_is_checked_on_the_route_master_up_opens(run_th, state, vpn):
    vpn(routes=["direct", "vm"])
    state.update(lambda data: data["masters"].clear())
    opened = run_th("master", "up")
    assert opened.returncode == 0, opened.stderr
    assert state.load()["masters"].keys() == {"cluster"}
    for names, connections in (((), [("cluster", "ok")]), (("cluster-vm",), [])):
        rows = _check(run_th, *names)
        assert [
            (r["subject"], r["result"]) for r in rows if r["group"] == "connections"
        ] == connections


def test_tunnel_used_by_no_destination_is_checked_on_the_default_holder(
    th_env, run_th, state, loopback_holder
):
    env, _ = th_env
    holder = loopback_holder("vm")
    _configure(
        env,
        run_th,
        f"""
{_LIMA}
[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"
extra_hosts = ["db.example.edu"]
""",
    )
    state.update(
        lambda data: data.update(
            instances={"th-vm": {"status": "Running"}}, routes={"default": "dev eth0"}
        )
    )
    rows = _check(
        run_th, "campus", failure=("tunnel-down", "th tunnel up campus --on vm")
    )
    assert [(r["group"], r["subject"], r["result"]) for r in rows] == [
        ("aliases", "vm", "ok"),
        ("holders", "vm", "ok"),
        ("tunnels", "campus on vm", "fail"),
        ("routing", "default route for campus on vm", "skipped"),
    ]

    _record(env, holder, ["db.example.edu"])
    state.update(lambda data: data["interfaces"].update(camp0="UP"))
    rows = _check(run_th, "campus")
    assert [(r["group"], r["result"]) for r in rows][2:] == [
        ("tunnels", "ok"),
        ("routing", "ok"),
    ]

    _configure(
        env,
        run_th,
        '[tunnel.campus]\nkind = "anyconnect"\nserver = "vpn.example.edu"\n',
    )
    invalid = _reply(run_th("check", "campus", "--json"), 2)
    assert [p["code"] for p in invalid["problems"]] == ["unknown-name"]


@pytest.fixture
def keyed_route(th_env, run_th, state, listening_port):
    env, home = th_env
    agent_socket = home / "agent.sock"
    _configure(
        env,
        run_th,
        f"""
[ssh]
identity_agent = "{agent_socket}"

[destination.cluster]
host = "127.0.0.1"
port = {listening_port}
key = "research"

[key.research]
file = "~/.ssh/research"
""",
    )
    programs = {
        name: shutil.which(name) for name in ("ssh-agent", "ssh-keygen", "ssh-add")
    }
    assert all(programs.values())
    for name in ("ssh-keygen", "ssh-add"):
        (home / "bin" / name).symlink_to(programs[name])
    agent_env = {
        **env,
        "SSH_AUTH_SOCK": str(agent_socket),
        "SSH_ASKPASS_REQUIRE": "never",
    }
    key = home / ".ssh/research"

    def local(name, *args):
        subprocess.run(
            [programs[name], *args],
            env=agent_env,
            input="",
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        )

    local("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    state.update(
        lambda data: data["hosts"].update(
            cluster={
                "true": {"code": 255, "stderr": "Permission denied (publickey).\n"}
            }
        )
    )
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
            yield lambda: local("ssh-add", key)
        finally:
            if agent.poll() is None:
                agent.terminate()
                try:
                    agent.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    agent.kill()


def test_locked_key_stops_before_login(run_th, calls, keyed_route):
    _check(run_th, failure=("key-locked", "th key unlock research"))
    assert not _ssh_sessions(calls())


def test_refused_login_and_no_login(run_th, calls, keyed_route):
    keyed_route()
    rows = _check(run_th, "--no-login")
    assert [(r["subject"], r["result"]) for r in rows if r["group"] == "logins"] == [
        ("cluster", "skipped")
    ]
    assert not _ssh_sessions(calls())
    rows = _check(run_th, failure=("login-refused", "th key unlock research"))
    assert "public key authorization" in rows[-1]["detail"]
    assert len(_ssh_sessions(calls())) == 1


def test_login_reply_in_another_encoding(th_env, run_th, state, listening_port):
    env, _ = th_env
    _configure(
        env,
        run_th,
        f"""
[destination.cluster]
host = "127.0.0.1"
port = {listening_port}
""",
    )
    for code in (0, 255):
        reply = {"code": code, "stderr": "Accès réservé\n", "encoding": "latin-1"}
        state.update(
            lambda data, reply=reply: data["hosts"].update(cluster={"true": reply})
        )
        if code:
            rows = _check(
                run_th, failure=("login-refused", "Log in once by hand to see why.")
            )
            assert "Acc\ufffds r\ufffdserv\ufffd" in rows[-1]["detail"]
        else:
            assert _check(run_th)[-1]["result"] == "ok"


def test_destination_name_selects_its_direct_route(
    th_env, run_th, state, listening_port
):
    env, _ = th_env
    _configure(
        env,
        run_th,
        f"""
{_LIMA}
[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "127.0.0.1"
port = {listening_port}
tunnel = "campus"
routes = ["direct", "vm"]
""",
    )
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Stopped"}})
    )
    rows = _check(run_th, "cluster", "--no-login")
    assert [(r["group"], r["subject"]) for r in rows] == [
        ("aliases", "cluster"),
        ("probes", "cluster"),
        ("logins", "cluster"),
    ]
    for names in (("cluster-vm",), ("campus",), ()):
        _check(run_th, *names, failure=("holder-stopped", "th holder start vm"))


def test_selection_unions_kinds_and_checks_each_alias_once(
    th_env, run_th, listening_port
):
    env, _ = th_env
    _configure(
        env,
        run_th,
        f"""
default_holder = "office"

[holder.office]
kind = "local"
{_LIMA}
[destination.office]
host = "127.0.0.1"
port = {listening_port}
routes = ["direct", "vm"]

[destination.lab]
host = "127.0.0.1"
port = {listening_port}
routes = ["office"]

[destination.store]
host = "127.0.0.1"
port = {listening_port}
""",
    )
    # The holder office, the destination's direct route and the routes
    # through the holder, but not the destination's route through vm.
    for names in (("office",), ("office", "lab-office")):
        rows = _check(run_th, *names, "--no-login")
        assert [r["subject"] for r in rows if r["group"] == "aliases"] == [
            "lab-office",
            "office",
        ]
        assert [r["subject"] for r in rows if r["group"] == "holders"] == ["office"]
    invalid = _reply(run_th("check", "office", "unknown", "--json"), 2)
    assert invalid["problems"][0]["code"] == "unknown-name"
    assert invalid["data"]["checks"] == []


@pytest.mark.parametrize("optional", [True, False])
@pytest.mark.parametrize("fault", ["silent", "refused", "login"])
def test_an_optional_destination_warns_without_failing(
    th_env, monkeypatch, optional, fault
):
    env, _ = th_env
    config = Config(
        None,
        {},
        {},
        {
            "spare": Destination(
                "spare.example", ("direct",), 22, False, "1m", optional=optional
            ),
            "main": Destination("main.example", ("direct",), 22, False, "1m"),
        },
        {},
        SSH("1m", 30, 3),
    )
    results = {"silent": "no response", "refused": "refused", "login": "ok"}
    logins = []

    def login(env, route):
        logins.append(route.alias)
        if route.alias == "spare" and fault == "login":
            return Problem("login-refused", "spare: batch login failed.")
        return "Batch login succeeded."

    monkeypatch.setattr(check, "_alias", lambda *args: "ok")
    monkeypatch.setattr(check, "_login", login)
    monkeypatch.setattr(
        interface,
        "report_probes",
        lambda endpoints, env: [
            probe_row(host, port, results[fault] if host == "spare.example" else "ok")
            for host, port in endpoints
        ],
    )
    data, problems = check.inspect(config, env, [], no_login=False)
    outcome = {
        (item["group"], item["subject"]): item["result"]
        for item in data["checks"]
        if item["group"] in {"probes", "logins"}
    }
    assert outcome["probes", "main"] == "ok"
    failing = "logins" if fault == "login" else "probes"
    if not optional:
        assert outcome[failing, "spare"] == "fail"
        assert [problem.code for problem in problems] == [
            "login-refused" if fault == "login" else "probe-failed"
        ]
        assert ("refused the connection" in problems[0].message) == (fault == "refused")
        return
    assert not problems
    assert outcome[failing, "spare"] == "warning"
    assert outcome["logins", "main"] == "ok"
    if fault != "login":
        # An unreachable server is not asked to authenticate.
        assert outcome["logins", "spare"] == "skipped" and logins == ["main"]
