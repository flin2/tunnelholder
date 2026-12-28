import json
import os
import shlex
import socket
import stat
import sys
import threading
from contextlib import nullcontext
from functools import partial

import pytest
from standins.driver import State

from tunnelholder import paths
from tunnelholder.config.load import load_config
from tunnelholder.errors import ActionFailed, Problem
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import commands, openconnect, vpn_dns, vpn_hosts
from tunnelholder.tunnel.status import VpnObservation

_ADDRESS = "192.0.2.8"
_HELPERS = {"openconnect-sso", "gp-saml-gui"}
_ANYCONNECT = "HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc\n"
_GLOBALPROTECT = (
    "HOST=https://vpn.example.edu/portal:group\nUSER=alice\nCOOKIE=fixture\nOS=linux\n"
)


def _reply(state, program, **reply):
    state.update(lambda data: data["replies"].update({program: reply}))


@pytest.fixture(params=["office", "local"])
def setup(request, th_env, loopback_holder, state):
    env, home = th_env
    holder = request.param
    host = loopback_holder("vm") if holder == "office" else home
    env.update(DISPLAY=":99", TUNNELHOLDER_TEST_WAIT="5")
    config = paths.config_path(env)
    config.parent.mkdir(parents=True)
    config.write_text(
        f"""
default_holder = "local"

[holder.local]
kind = "local"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
client_version = "5.1"
interface = "camp0"
extra_hosts = ["{_ADDRESS}"]

[tunnel.lab]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["{_ADDRESS}"]
""",
        encoding="utf-8",
    )
    holder_env = {**env}
    if holder == "office":
        holder_env.update(
            HOME=str(host),
            XDG_CACHE_HOME=str(host / ".cache"),
            XDG_CONFIG_HOME=str(host / ".config"),
            XDG_RUNTIME_DIR=str(host / "run"),
            XDG_STATE_HOME=str(host / ".local/state"),
        )
    _reply(state, "openconnect-sso", stdout=_ANYCONNECT)
    _reply(state, "gp-saml-gui", stdout=_GLOBALPROTECT)
    return holder, holder_env, host


def _command(run_th, setup, verb, name="campus", *opts, tty=False):
    holder, _, _ = setup
    # Exercise --on for the SSH holder and the configured default locally.
    if holder == "office":
        opts += ("--on", holder)
    return run_th("tunnel", verb, name, *opts, tty=tty)


def _successful(result):
    assert result.returncode == 0, (result.stdout, result.stderr)


def _kills(calls):
    return [
        call["args"]
        for call in calls()
        if call["program"] == "sudo" and "kill" in call["args"]
    ]


@pytest.mark.parametrize(
    "name, library, expected_options, endpoint",
    [
        (
            "campus",
            "OpenSSL",
            [
                "--cookie-on-stdin",
                "--protocol=anyconnect",
                "--servercert",
                "pin-sha256:abc",
                "--useragent",
                "AnyConnect Linux_64 5.1",
                "--version-string",
                "5.1",
            ],
            "vpn.example.edu",
        ),
        (
            "lab",
            "OpenSSL",
            [
                "--passwd-on-stdin",
                "--protocol=gp",
                "--user",
                "alice",
                "--os",
                "linux",
                "--usergroup",
                "portal:group",
            ],
            "https://vpn.example.edu",
        ),
        (
            "lab",
            "GnuTLS",
            [
                "--passwd-on-stdin",
                "--protocol=gp",
                "--user",
                "alice",
                "--os",
                "linux",
                "--usergroup",
                "portal:group",
            ],
            "https://vpn.example.edu",
        ),
    ],
)
def test_start_arguments(
    setup, run_th, th_env, state, calls, name, library, expected_options, endpoint
):
    if name == "lab":
        if sys.platform == "darwin":
            pytest.skip("This case exercises the Linux GlobalProtect helper")
        env, _ = th_env
        config = paths.config_path(env)
        current = config.read_text(encoding="utf-8")
        config.write_text(
            current.replace(
                '[tunnel.lab]\nkind = "anyconnect"',
                '[tunnel.lab]\nkind = "globalprotect"\n'
                'user = "alice"\nlegacy_tls = true',
            ),
            encoding="utf-8",
        )
    _, holder_env, home = setup
    lookup = home / "bin/openconnect"
    executable = lookup.parent / "resolved" / lookup.name
    executable.parent.mkdir()
    lookup.rename(executable)
    lookup.symlink_to(executable)
    # The launch and the record use resolved programs; the test home may be a link.
    executable = executable.resolve()
    _reply(state, "openconnect --version", stdout=f"OpenConnect\nUsing {library} 3.0\n")
    prefix = []
    if name == "lab" and library == "OpenSSL":
        config = str(openconnect.login._legacy_config(None))
        prefix = [f"OPENSSL_CONF={config}"]
        _reply(state, "openconnect", require_env={"OPENSSL_CONF": config})
    _successful(_command(run_th, setup, "up", name))

    device = "camp0" if name == "campus" else "th-lab"
    directory = paths.state_dir(holder_env) / "tunnels"
    log = directory / f"{name}.log"
    pid_file = directory / f"{name}.pid"
    slicer = shlex.quote(str((home / "bin/vpn-slice").resolve()))
    script = f"{slicer} -v {_ADDRESS} >>{shlex.quote(str(log))} 2>&1"
    expected = [
        *expected_options,
        "--interface",
        device,
        "--script",
        script,
        "--background",
        "--pid-file",
        str(pid_file),
        "--syslog",
        "--disable-ipv6",
        endpoint,
    ]
    assert {
        "program": "openconnect",
        "args": expected,
        "home": str(home),
        "stdin": "fixture\n",
    } in calls()
    sudo = [call["args"] for call in calls() if call["program"] == "sudo"]
    assert sudo == [["-v"], ["-n", "-v"], ["-n", *prefix, str(executable), *expected]]
    version = [
        c["args"] for c in calls() if c["program"] == "openconnect" and "stdin" not in c
    ]
    assert version == ([["--version"]] if name == "lab" else [])
    record = records.read(name, holder_env)
    assert record["executable"] == str(executable)
    assert record["pid"] == int(pid_file.read_text())
    assert records.match(record, holder_env).state == "running"
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert state.load()["routes"][_ADDRESS] == f"dev {device}"
    # The agent shares this test's process group; OpenConnect must have its own.
    (process,) = state.load()["processes"].values()
    assert process["pgrp"] != os.getpgrp()
    # The cookie reached OpenConnect's standard input and no holder file.
    for directory in (paths.state_dir(holder_env), home / "run"):
        for entry in directory.rglob("*"):
            if entry.is_file() and not entry.is_symlink():
                assert b"fixture" not in entry.read_bytes()


def test_pid_file_under_private_umask(setup, run_th, state):
    _, holder_env, _ = setup
    # As root under this umask, OpenConnect would create a file the holder can't read.
    _reply(state, "openconnect", umask=0o077)
    _successful(_command(run_th, setup, "up"))
    record = records.read("campus", holder_env)
    assert records.match(record, holder_env).state == "running"
    info = (paths.state_dir(holder_env) / "tunnels/campus.pid").stat()
    assert (info.st_uid, stat.S_IMODE(info.st_mode)) == (os.getuid(), 0o600)


@pytest.mark.parametrize("failure", ["missing", "refused"])
def test_login_helper_failure_names_its_cause(
    setup, run_th, th_env, state, calls, failure
):
    _, home = th_env
    if failure == "missing":
        (home / "bin/openconnect-sso").unlink()
    else:
        _reply(
            state, "openconnect-sso", stdout="HOST=vpn.example.edu\nCOOKIE=fixture\n"
        )
    result = _command(run_th, setup, "up")
    assert result.returncode == 1
    assert result.stderr.count("error: ") == 1
    if failure == "missing":
        assert (
            "Program 'openconnect-sso' was not found.\nRun th doctor." in result.stderr
        )
        assert not any(c["program"] in {"ssh", "sudo"} for c in calls())
    else:
        assert "error: Login result FINGERPRINT is missing." in result.stderr


def test_state_path_quoted(run_th, th_env, state, calls):
    env, home = th_env
    env["DISPLAY"] = ":99"
    env["XDG_STATE_HOME"] = str(home / "state $with a 'quote")
    paths.config_path(env).parent.mkdir(parents=True)
    paths.config_path(env).write_text(
        f"""
[holder.local]
kind = "local"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["{_ADDRESS}"]
""",
        encoding="utf-8",
    )
    _reply(state, "openconnect-sso", stdout=_ANYCONNECT)
    _reply(state, "vpn-slice", stdout="slice ran\n")
    _successful(run_th("tunnel", "up", "campus"))
    record = records.read("campus", env)
    assert record["log"] == str(paths.state_dir(env) / "tunnels/campus.log")
    assert (paths.state_dir(env) / "tunnels/campus.log").read_text() == "slice ran\n"
    assert next(c["args"] for c in calls() if c["program"] == "vpn-slice") == [
        "-v",
        _ADDRESS,
    ]


def test_custom_interface_collision(setup, run_th, state, calls):
    _successful(_command(run_th, setup, "up"))
    start_calls = calls()
    result = _command(run_th, setup, "up", "lab")
    assert result.returncode == 1
    assert "already routes through 'camp0'" in result.stderr
    added = calls()[len(start_calls) :]
    assert not any(c["program"] in _HELPERS | {"sudo"} for c in added)
    assert not any(c["args"][:2] == ["route", "replace"] for c in calls())
    assert state.load()["routes"][_ADDRESS] == "dev camp0"


@pytest.mark.parametrize(
    "problem, expected",
    [
        ("openconnect", "Program 'openconnect' was not found"),
        ("vpn-slice", "Program 'vpn-slice' was not found"),
        ("proc", "hidepid"),
        ("link", "without a matching record"),
        ("route", "already routes through 'tailscale2'"),
        ("route-query", "ip route get 192.0.2.8 exited with code 2"),
    ],
)
def test_refused_before_login(setup, run_th, state, calls, problem, expected):
    _, _, holder_home = setup
    if problem in {"openconnect", "vpn-slice"}:
        (holder_home / "bin" / problem).unlink()
    elif problem == "proc":
        (holder_home / "proc/1/stat").unlink()
    elif problem == "link":
        state.update(lambda data: data["interfaces"].update(camp0="UP"))
    elif problem == "route":
        state.update(lambda data: data["routes"].update({_ADDRESS: "dev tailscale2"}))
    elif problem == "route-query":
        _reply(state, "ip route get", code=2, stderr="Operation not permitted\n")
    result = _command(run_th, setup, "up")
    assert result.returncode == 1
    assert expected in result.stderr
    assert not any(c["program"] in _HELPERS | {"sudo"} for c in calls())


def test_resolver_failure_is_reported(setup, th_env, calls, monkeypatch):
    holder, holder_env, _ = setup
    env, _ = th_env
    config = load_config(paths.config_path(env), env=env)
    body = interface.request_payload(config, "campus", holder, replace=False)
    attempted = []

    def unavailable(host, port, family, kind, **options):
        attempted.append((host, family, kind, options["flags"]))
        raise socket.gaierror(socket.EAI_NONAME)

    monkeypatch.setattr(openconnect.socket, "getaddrinfo", unavailable)
    running, problems = openconnect.preflight(body, holder_env)
    assert not running and [p.code for p in problems] == ["host-unresolved"]
    assert attempted == [
        (_ADDRESS, socket.AF_INET, socket.SOCK_STREAM, socket.AI_NUMERICHOST)
    ]
    assert not any(c["program"] in _HELPERS | {"sudo"} for c in calls())


def _repairs(calls):
    return [
        c["args"] for c in calls() if c["program"] == "sudo" and "replace" in c["args"]
    ]


def test_routes_wait_for_background_setup(setup, run_th, state, calls):
    _, holder_env, _ = setup
    state.update(lambda data: data["routes"].update(default="dev eth0"))
    # OpenConnect returns before its child creates the interface and runs the
    # script, which finishes only after several further looks at the routes.
    _reply(state, "openconnect", setup_after=5)
    _successful(_command(run_th, setup, "up"))
    assert state.load()["interfaces"]["camp0"] == "UP"
    assert state.load()["routes"][_ADDRESS] == "dev camp0"
    assert not _repairs(calls) and not _kills(calls)
    record = records.read("campus", holder_env)
    assert records.match(record, holder_env).state == "running"


@pytest.mark.parametrize(
    "scenario", ["repair", "refuse", "unrepaired", "down", "default", "protected"]
)
def test_verify_routes(setup, run_th, th_env, calls, state, scenario):
    _, holder_env, _ = setup
    env, _ = th_env
    # The same limit covers login and the wait for the tunnel's own routes.
    env["TUNNELHOLDER_TEST_WAIT"] = "3"
    state.update(lambda data: data["routes"].update(default="dev eth0"))
    denied = "RTNETLINK answers: Operation not permitted"
    if scenario == "default":
        _reply(state, "openconnect", default_route=True)
    elif scenario == "protected":
        _reply(state, "vpn-slice", skip_hosts=[_ADDRESS], routes={_ADDRESS: "dev tun2"})
    elif scenario == "down":
        _reply(state, "vpn-slice", code=1)
    else:
        _reply(state, "vpn-slice", skip_hosts=[_ADDRESS])
        if scenario == "refuse":
            _reply(state, "ip route replace", code=2, stderr=f"{denied}\n")
        elif scenario == "unrepaired":
            _reply(state, "ip route replace", skip=True)
    expected_repair = ["-n", "ip", "route", "replace", f"{_ADDRESS}/32", "dev", "camp0"]
    result = _command(run_th, setup, "up", tty=scenario == "refuse")
    assert _repairs(calls) == (
        [] if scenario in {"default", "protected"} else [expected_repair]
    ), (result.stdout, result.stderr)
    if scenario == "repair":
        _successful(result)
        assert state.load()["routes"][_ADDRESS] == "dev camp0"
        assert not _kills(calls)
    else:
        assert result.returncode == 1
        expected = {
            "refuse": f"via 'camp0'. It said: {denied}",
            "unrepaired": "via 'camp0'. It still routes through 'eth0'.",
            "down": "via 'camp0'. It said: Error: Device for nexthop is not up.",
            "default": "The default route uses tunnel interface 'camp0'.",
            "protected": "via 'camp0'. It already routes through 'tun2'.",
        }[scenario]
        errors = [
            line
            for line in (result.stdout + result.stderr).splitlines()
            if line.startswith("error: ")
        ]
        assert len(errors) == 1 and expected in errors[0], errors
        assert _kills(calls) == [["-n", "kill", "-INT", "1000"]]
        assert records.read("campus", holder_env) is None
        assert not state.load()["processes"]
        assert state.load()["routes"]["default"] == "dev eth0"


def test_probe_failure_keeps_tunnel_up(setup, run_th, th_env):
    holder, holder_env, _ = setup
    env, _ = th_env
    try:
        port = socket.socket()
    except PermissionError:
        pytest.skip("Sandbox denies creating a TCP socket")
    with port:
        try:
            port.bind(("127.0.0.1", 0))
        except PermissionError:
            pytest.skip("Sandbox denies binding a local TCP port")
        number = port.getsockname()[1]
        with paths.config_path(env).open("a", encoding="utf-8") as config:
            config.write(
                f"""
[destination.cluster]
host = "127.0.0.1"
port = {number}
tunnel = "campus"
routes = ["{holder}"]
"""
            )
        result = _command(run_th, setup, "up")
        _successful(result)
        # The port is bound but not listening, so the kernel refuses it.
        assert (
            f"Tunnel 'campus' is up. Connection refused by 127.0.0.1:{number}."
            in result.stderr
        )
        record = records.read("campus", holder_env)
        assert records.match(record, holder_env).state == "running"


def test_closed_probe_leaves_the_tunnel_up(setup, th_env, state, monkeypatch, capsys):
    holder, holder_env, _ = setup
    env, _ = th_env
    config = load_config(paths.config_path(env), env=env)
    body = interface.request_payload(config, "campus", holder, replace=False)
    body["tunnel"]["probes"] = [["127.0.0.1", 1234]]

    def refused(address, *, timeout):
        assert address == ("127.0.0.1", 1234) and 0 < timeout <= 10
        raise ConnectionRefusedError

    monkeypatch.setattr(openconnect.socket, "create_connection", refused)
    result = openconnect.login.parse(_ANYCONNECT, body["tunnel"])
    openconnect.start(body, result, holder_env)
    assert (
        "Tunnel 'campus' is up. Connection refused by 127.0.0.1:1234."
        in capsys.readouterr().err
    )
    assert (
        records.match(records.read("campus", holder_env), holder_env).state == "running"
    )
    assert len(state.load()["processes"]) == 1


def test_slicer_gets_addresses_resolved_on_holder(
    setup, th_env, state, calls, monkeypatch
):
    holder, holder_env, _ = setup
    env, _ = th_env
    config = load_config(paths.config_path(env), env=env)
    body = interface.request_payload(config, "campus", holder, replace=False)
    hosts = ["cluster.example.edu", _ADDRESS]
    body["tunnel"]["hosts"] = hosts
    resolved = {"cluster.example.edu": "192.0.2.9", _ADDRESS: _ADDRESS}

    def resolve(host, port, family, kind, **options):
        return [(family, kind, 6, "", (resolved[host], 0))]

    monkeypatch.setattr(openconnect.socket, "getaddrinfo", resolve)
    result = openconnect.login.parse(_ANYCONNECT, body["tunnel"])
    openconnect.start(body, result, holder_env)
    # vpn-slice routes addresses itself; a name would need the VPN's DNS.
    (args,) = [c["args"] for c in calls() if c["program"] == "vpn-slice"]
    assert args == ["-v", "192.0.2.9", _ADDRESS]
    routes = state.load()["routes"]
    assert routes["192.0.2.9"] == routes[_ADDRESS] == "dev camp0"
    assert not _repairs(calls)
    assert records.read("campus", holder_env)["definition"]["hosts"] == hosts


def test_report_routes_every_address(th_env, state, monkeypatch, capsys):
    env, _ = th_env
    second = "192.0.2.9"

    def resolve(host, port, family, kind, **options):
        return [(family, kind, 6, "", (address, 0)) for address in (_ADDRESS, second)]

    monkeypatch.setattr(openconnect.socket, "getaddrinfo", resolve)
    routes = {_ADDRESS: "dev camp0", second: "dev eth0"}
    state.update(lambda data: data["routes"].update(routes))
    report = openconnect.report_routes(["cluster.example.edu"], env)
    host = {"address": _ADDRESS, "dev": None}
    assert report["hosts"] == {"cluster.example.edu": host}
    running = {"process": "running", "record": {"interface": "camp0"}}
    commands._show(
        "campus",
        "local",
        VpnObservation(
            {**running, "interface_present": True, "mode": "system"},
            report,
            [],
            holder_mode="system",
            context_available=False,
            network_available=True,
        ),
    )
    assert "campus on local: degraded via camp0" in capsys.readouterr().out


def test_report_network_resolves_hosts_concurrently(th_env, state, monkeypatch):
    env, _ = th_env
    missing, cluster = "missing.example.edu", "cluster.example.edu"
    addresses = ("127.0.0.2", "127.0.0.1")
    lookups = []
    connections = []
    barrier = threading.Barrier(2, timeout=5)

    def resolve(host, port, family, kind, *, flags):
        lookups.append(host)
        barrier.wait()  # Serial lookups would break the barrier.
        if host == missing:
            raise socket.gaierror(socket.EAI_NONAME)
        return [
            (family, kind, socket.IPPROTO_TCP, "", (address, 0))
            for address in (*addresses, addresses[0])
        ]

    def connect(address, *, timeout):
        connections.append(address)
        return nullcontext()

    monkeypatch.setattr(openconnect.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(openconnect.socket, "create_connection", connect)
    routes = {address: "dev camp0" for address in addresses}
    state.update(lambda data: data["routes"].update(routes))
    report = openconnect.report_network(
        [missing, cluster, cluster], [[cluster, 1234], [missing, 4321]], env
    )

    assert sorted(lookups) == sorted([missing, cluster])
    assert list(report["routes"]["hosts"].items()) == [
        (missing, {"address": None, "dev": None}),
        (cluster, {"address": addresses[0], "dev": "camp0"}),
    ]
    assert connections == [(address, 1234) for address in addresses]
    assert report["probes"] == [
        {"host": cluster, "port": 1234, "ok": True},
        {"host": missing, "port": 4321, "ok": False},
    ]


def test_probes_run_concurrently(th_env, monkeypatch):
    env, _ = th_env
    barrier = threading.Barrier(2, timeout=5)

    def connect(address, *, timeout):
        barrier.wait()  # Probes one after another would break the barrier.
        return nullcontext()

    monkeypatch.setattr(openconnect.socket, "create_connection", connect)
    probes = [["127.0.0.1", 1234], ["127.0.0.2", 1234]]
    assert openconnect.report_probes(probes, env) == [
        {"host": host, "port": port, "ok": True} for host, port in probes
    ]


def test_replace_waits_for_valid_login(setup, run_th, state, calls):
    _, holder_env, _ = setup
    _successful(_command(run_th, setup, "up"))
    raw_record = paths.state_dir(holder_env) / "tunnels/campus.json"
    before = raw_record.read_bytes()
    calls_before = len(calls())
    result = _command(run_th, setup, "up")
    _successful(result)
    assert "--replace" in result.stderr
    assert not any(c["program"] in _HELPERS | {"sudo"} for c in calls()[calls_before:])
    _reply(state, "openconnect-sso", code=1)
    assert _command(run_th, setup, "up", "campus", "--replace").returncode == 1
    assert raw_record.read_bytes() == before
    assert (
        records.match(records.read("campus", holder_env), holder_env).state == "running"
    )
    assert not _kills(calls)
    _reply(state, "openconnect-sso", stdout=_ANYCONNECT)
    _successful(_command(run_th, setup, "up", "campus", "--replace"))
    assert _kills(calls) == [["-n", "kill", "-INT", "1000"]]
    assert records.read("campus", holder_env)["pid"] == 1001


def test_launch_failure_after_replacing_mentions_old_tunnel(
    setup, run_th, state, calls
):
    _, holder_env, _ = setup
    _successful(_command(run_th, setup, "up"))
    diagnostic = "OpenConnect stand-in refused the login."
    _reply(state, "openconnect", code=1, stderr=f"{diagnostic}\n")
    result = _command(run_th, setup, "up", "campus", "--replace")
    assert result.returncode == 1 and "was already stopped" in result.stderr
    log = paths.state_dir(holder_env) / "tunnels/campus.log"
    assert diagnostic in log.read_text(encoding="utf-8")
    assert _kills(calls) == [["-n", "kill", "-INT", "1000"]]
    assert records.read("campus", holder_env) is None


def test_replace_rechecks_route_exposed_by_stop(setup, run_th, state, calls):
    _, holder_env, _ = setup
    _successful(_command(run_th, setup, "up"))
    state.update(lambda data: data["routes"].update(default="dev tun2"))
    before = len(calls())
    result = _command(run_th, setup, "up", "campus", "--replace")
    assert result.returncode == 1 and "already routes through 'tun2'" in result.stderr
    assert "was already stopped" in result.stderr
    assert _kills(calls) == [["-n", "kill", "-INT", "1000"]]
    assert not any(c["program"] == "openconnect" for c in calls()[before:])
    assert records.read("campus", holder_env) is None


def test_mismatch_prevents_start_and_stop(setup, run_th, calls):
    _, holder_env, home = setup
    _successful(_command(run_th, setup, "up"))
    record = records.read("campus", holder_env)
    cmdline = home / "proc" / str(record["pid"]) / "cmdline"
    original = cmdline.read_bytes()
    cmdline.write_bytes(original.replace(b"camp0\0", b"camp1\0"))
    before = len(calls())
    for verb in ("up", "down"):
        result = _command(run_th, setup, verb)
        assert result.returncode == 1 and "process identity mismatch" in result.stderr
        assert result.stderr.count("error: ") == 1
    assert records.read("campus", holder_env) == record
    assert not any(c["program"] in _HELPERS | {"sudo"} for c in calls()[before:])
    cmdline.write_bytes(original)
    _successful(_command(run_th, setup, "down"))
    assert _kills(calls) == [["-n", "kill", "-INT", str(record["pid"])]]
    assert records.read("campus", holder_env) is None
    _successful(_command(run_th, setup, "down"))


def test_down_refuses_unowned_interface(setup, run_th, state, calls):
    state.update(lambda data: data["interfaces"].update({"th-lab": "UP"}))
    result = _command(run_th, setup, "down", "lab")
    assert (
        result.returncode == 1 and "without a matching tunnel process" in result.stderr
    )
    assert result.stderr.count("error: ") == 1
    assert not any(c["program"] == "sudo" for c in calls())


def test_log_symlink_is_refused(setup, run_th, calls):
    _, holder_env, home = setup
    directory = paths.state_dir(holder_env) / "tunnels"
    paths.private_dir(directory.parent)
    paths.private_dir(directory)
    log = directory / "campus.log"
    target = home / "target.log"
    target.write_text("untouched\n", encoding="utf-8")
    log.symlink_to(target)
    result = _command(run_th, setup, "up")
    assert result.returncode == 1 and "Cannot prepare tunnel log" in result.stderr
    assert target.read_text() == "untouched\n"
    assert not any(c["program"] == "openconnect" for c in calls())


def test_status_and_report_are_read_only(setup, run_th, th_env, state, calls):
    holder, _, _ = setup
    env, home = th_env
    # One multipath default route, as iproute2 shows it.
    multipath = "proto static\n\tnexthop dev eth1 weight 1\n\tnexthop dev eth0 weight 1"
    state.update(lambda data: data["routes"].update(default=multipath))
    _successful(_command(run_th, setup, "up"))
    before = len(calls())
    result = run_th("tunnel", "status", "campus")
    _successful(result)
    assert f"campus on {holder}: up via camp0" in result.stdout
    assert f"{_ADDRESS}: camp0" in result.stdout
    if holder == "local":
        assert "office: unreachable" in result.stdout
    report_sessions = [
        c
        for c in calls()[before:]
        if c["program"] == "ssh" and c["args"][-1].endswith("agent report")
    ]
    assert len(report_sessions) == (1 if holder == "local" else 2)
    for session in report_sessions:
        assert {"ControlMaster=no", "-T", "BatchMode=yes", "ConnectTimeout=10"} <= set(
            session["args"]
        )

    config = load_config(paths.config_path(env), env=env)
    code, report = interface.run_session(
        config,
        holder,
        "report",
        payload={
            "interface": 3,
            "sections": ["routes"],
            "context": None,
            "hosts": [_ADDRESS],
            "probes": [],
            "tunnels": None,
        },
        read_only=True,
        env=env,
    )
    assert code == 0
    assert report == {
        "routes": {
            "hosts": {_ADDRESS: {"address": _ADDRESS, "dev": "camp0"}},
            "default": ["eth1", "eth0"],
        }
    }
    assert not any(c["program"] == "sudo" for c in calls()[before:])
    assert not list((home / "run/tunnelholder/requests").glob("*.json"))


_PRIVATE = "cluster.example.edu"
_PUBLIC = "visible.example.edu"
_PUBLIC_IP = "198.51.100.15"
_DNS_IP = "10.77.0.53"
_PRIVATE_IPS = ("10.77.0.10", "10.77.0.11")
_HOSTS = b"# Local settings\n127.0.0.1 localhost\n"


def _dns_fixture(setup, th_env, state, *, hosts=(_PRIVATE, _ADDRESS)):
    holder, _, home = setup
    env, _ = th_env
    config = paths.config_path(env)
    config.write_text(
        config.read_text().replace(json.dumps([_ADDRESS]), json.dumps(hosts)),
        encoding="utf-8",
    )
    hosts_file = home / "etc/hosts"
    hosts_file.parent.mkdir(exist_ok=True)
    hosts_file.write_bytes(_HOSTS)
    state.update(lambda data: data["routes"].update(default="dev eth0"))
    _reply(state, "openconnect", vpn_dns=_DNS_IP)
    body = interface.request_payload(
        load_config(config, env=env), "campus", holder, replace=False
    )
    return body, hosts_file


def _fixture_resolver(monkeypatch, hosts_file, *, read_file=True):
    numeric = socket.getaddrinfo
    calls = []

    def address_info(host, port, family, kind, *, flags):
        assert flags == socket.AI_NUMERICHOST
        calls.append(host)
        if host == _PUBLIC:
            found = [_PUBLIC_IP]
        elif read_file and not host[0].isdigit():
            key = host.lower()
            found = []
            for line in hosts_file.read_text().splitlines():
                words = line.split("#", 1)[0].split()
                if key in [word.lower() for word in words[1:]]:
                    found.append(words[0])
        else:
            return numeric(host, port, family, kind, flags=flags)
        return [(family, kind, 6, "", (address, 0)) for address in found]

    monkeypatch.setattr(socket, "getaddrinfo", address_info)
    return calls


def _start_dns(body, env):
    text = _GLOBALPROTECT if body["tunnel"]["kind"] == "globalprotect" else _ANYCONNECT
    openconnect.start(body, openconnect.login.parse(text, body["tunnel"]), env)


def _route_adds(calls):
    return [
        c["args"]
        for c in calls()
        if c["program"] == "sudo" and c["args"][:4] == ["-n", "ip", "route", "add"]
    ]


def _rp_filter(env, system, device):
    for name, value in (("all", system), ("camp0", device)):
        if value is not None:
            directory = paths.proc_root(env) / "sys/net/ipv4/conf" / name
            directory.mkdir(parents=True)
            (directory / "rp_filter").write_text(f"{value}\n")


@pytest.mark.parametrize(
    ("system", "device", "expected"),
    [
        (1, 0, True),
        (0, 1, True),
        (1, 2, False),
        (2, 1, False),
        (0, 0, False),
        (None, 1, False),
        (1, "invalid", False),
    ],
)
def test_strict_reverse_path_filter(th_env, system, device, expected):
    env, _ = th_env
    _rp_filter(env, system, device)
    assert openconnect._strict_rp_filter("camp0", env) is expected


@pytest.fixture
def dns_route(th_env, state):
    env, _ = th_env
    gateway = "198.51.100.22"
    token = "a" * 32

    def setup(data):
        data["interfaces"]["camp0"] = "UP"
        data["aliases"]["camp0"] = f"tunnelholder-{token}:{gateway}"
        data["routes"]["default"] = "dev eth0"

    state.update(setup)
    return partial(openconnect._dns_route, "camp0", gateway, token, set(), env)


@pytest.mark.parametrize(("device", "kind"), [("wg0", "wireguard"), ("corp0", "tun")])
def test_dns_preserves_other_tunnel_subnet(dns_route, state, calls, device, kind):
    def setup(data):
        data["link_kinds"] = {device: kind}
        data["subnets"] = {"10.77.0.0/24": f"dev {device}"}

    state.update(setup)
    with (
        pytest.raises(ActionFailed, match="already routes through"),
        dns_route(_DNS_IP),
    ):
        pytest.fail("queried despite conflicting tunnel subnet")
    assert not any(c["program"] == "sudo" for c in calls())


@pytest.mark.parametrize("when", ["before", "during"])
def test_dns_route_checks_launch_identity(dns_route, state, calls, when):
    def replace(data):
        data["aliases"]["camp0"] = "tunnelholder-" + "b" * 32 + ":198.51.100.22"
        if when == "during":
            # The kernel dropped the old route. A new owner uses the same name and IP.
            data["routes"][_DNS_IP] = "dev camp0"

    if when == "before":
        state.update(replace)
    with pytest.raises(ActionFailed, match="ownership"), dns_route(_DNS_IP):
        state.update(replace)
    assert len(_route_adds(calls)) == int(when == "during")
    assert not any(c["args"][:4] == ["-n", "ip", "route", "del"] for c in calls())
    assert (_DNS_IP in state.load()["routes"]) == (when == "during")


def test_dns_skips_a_conflicting_server(dns_route, state, calls, monkeypatch):
    secondary = "10.77.0.54"
    state.update(lambda data: data["routes"].update({_DNS_IP: "dev eth0"}))
    seen = []

    def lookup(name, server, binding, deadline):
        seen.append(server)
        assert state.load()["routes"][_DNS_IP] == "dev eth0"
        assert state.load()["routes"][secondary] == "dev camp0"
        return _PRIVATE_IPS

    monkeypatch.setattr(socket, "SO_BINDTODEVICE", 25, raising=False)
    monkeypatch.setattr(vpn_dns, "_lookup", lookup)
    result = vpn_dns.resolve(
        (_PRIVATE,), (_DNS_IP, secondary), "camp0", route=dns_route
    )
    assert result == {_PRIVATE: _PRIVATE_IPS}
    assert seen == [secondary]
    assert [args[4] for args in _route_adds(calls)] == [f"{secondary}/32"]
    assert state.load()["routes"] == {"default": "dev eth0", _DNS_IP: "dev eth0"}


@pytest.mark.parametrize(
    ("server", "route", "failure"),
    [
        (_DNS_IP, "dev camp0", None),
        (_DNS_IP, "dev eth0", "route-conflict"),
        (_DNS_IP, "local dev lo", "route-conflict"),
        (_DNS_IP, "dev tun1", "route-conflict"),
        ("198.51.100.22", "dev eth0", "route-loop"),
    ],
)
def test_dns_preserves_existing_route(dns_route, state, calls, server, route, failure):
    state.update(lambda data: data["routes"].update({server: route}))
    check = pytest.raises(ActionFailed) if failure else nullcontext()
    with (
        check as error,
        dns_route(server),
    ):
        assert failure is None
    if failure:
        assert error.value.problems[0].code == failure
    assert not any(c["program"] == "sudo" for c in calls())
    assert state.load()["routes"][server] == route


@pytest.mark.parametrize(
    "outcome", ["answer", "timeout", "delete-error", "delete-skipped", "add-error"]
)
def test_system_dns_temporary_route(th_env, setup, state, calls, monkeypatch, outcome):
    _, env, _ = setup
    body, hosts_file = _dns_fixture(setup, th_env, state, hosts=(_PRIVATE,))
    _fixture_resolver(monkeypatch, hosts_file)
    _rp_filter(env, 1, 1)
    secondary = "10.77.0.54"
    _reply(state, "openconnect", vpn_dns=f"{_DNS_IP} {secondary}")
    if outcome == "delete-error":
        _reply(state, "ip route del", code=2)
    if outcome == "delete-skipped":
        _reply(state, "ip route del", skip=True)
    if outcome == "add-error":
        _reply(state, "ip route add", code=2)
    seen = []

    def lookup(name, server, binding, deadline):
        seen.append(server)
        assert binding == b"camp0\0"
        assert hosts_file.read_bytes() == _HOSTS
        assert state.load()["routes"] == {"default": "dev eth0", server: "dev camp0"}
        if server == _DNS_IP or outcome == "timeout":
            raise TimeoutError
        return (secondary,)

    def answer(hosts, servers, device, holder_env, route):
        return vpn_dns.resolve(hosts, servers, device, route=route)

    monkeypatch.setattr(socket, "SO_BINDTODEVICE", 25, raising=False)
    monkeypatch.setattr(vpn_dns, "_lookup", lookup)
    monkeypatch.setattr(openconnect, "_vpn_answers", answer)
    if outcome == "answer":
        _start_dns(body, env)
        assert seen == [_DNS_IP, secondary]
        # The second server becomes a verified destination only after DNS cleanup.
        assert [args[4] for args in _route_adds(calls)] == [
            f"{ip}/32" for ip in (_DNS_IP, secondary, secondary)
        ]
        assert state.load()["routes"] == {"default": "dev eth0", secondary: "dev camp0"}
        assert secondary.encode() in hosts_file.read_bytes()
    else:
        with pytest.raises(ActionFailed) as failure:
            _start_dns(body, env)
        if outcome == "timeout":
            assert seen == [_DNS_IP, secondary]
            assert failure.value.problems[0].code == "host-unresolved"
        else:
            assert seen == ([] if outcome == "add-error" else [_DNS_IP])
            assert failure.value.problems[0].code == "route-failed"
        assert hosts_file.read_bytes() == _HOSTS
        assert records.read("campus", env) is None
        assert state.load()["routes"] == {"default": "dev eth0"}
    assert [
        c["args"][4:]
        for c in calls()
        if c["program"] == "sudo" and c["args"][:4] == ["-n", "ip", "route", "del"]
    ] == [[f"{ip}/32", "dev", "camp0"] for ip in seen]


@pytest.mark.parametrize("kind", ["anyconnect", "globalprotect"])
def test_system_dns_routes_then_publishes(
    setup, th_env, state, calls, run_th, monkeypatch, capsys, kind
):
    _, env, _ = setup
    alias = "Cluster.Example.edu."
    body, hosts_file = _dns_fixture(
        setup,
        th_env,
        state,
        hosts=(alias, _PRIVATE, _PRIVATE.upper(), _PUBLIC, _ADDRESS),
    )
    body["tunnel"].update(kind=kind, probes=[[_PRIVATE, 22]])
    _reply(state, "openconnect", vpn_dns=_DNS_IP, setup_after=6)
    observed = _fixture_resolver(monkeypatch, hosts_file)

    def answer(hosts, servers, device, holder_env, route):
        assert hosts == (alias,) and servers == (_DNS_IP,) and device == "camp0"
        assert holder_env is env
        assert route is nullcontext
        assert hosts_file.read_bytes() == _HOSTS
        record = records.read("campus", env)
        assert records.match(record, env).state == "running"
        return {alias: (*_PRIVATE_IPS, _ADDRESS)}

    monkeypatch.setattr(openconnect, "_vpn_answers", answer)
    assert openconnect.preflight(body, env) == (False, [])
    observed.clear()
    _start_dns(body, env)
    assert "is up, traffic not confirmed." in capsys.readouterr().err
    # Preflight under lock, then publication check for every configured name.
    for host in (alias, _PRIVATE, _PRIVATE.upper(), _PUBLIC):
        assert observed.count(host) == 2
    for host in (alias, _PRIVATE):
        assert hosts_file.read_text().count(f"\t{host}\t") == len(_PRIVATE_IPS) + 1
    routes = state.load()["routes"]
    assert routes == {
        "default": "dev eth0",
        **dict.fromkeys((*_PRIVATE_IPS, _ADDRESS, _PUBLIC_IP), "dev camp0"),
    }
    assert sorted(args[4] for args in _route_adds(calls)) == sorted(
        f"{address}/32" for address in routes if address != "default"
    )
    entries = vpn_hosts.entries(hosts_file)
    (entry,) = entries.values()
    assert list(entries) == [_PRIVATE]
    record = records.read("campus", env)
    assert record["addresses"] is None
    assert entry[1] == vpn_hosts.owner(
        os.getuid(), "camp0", record["pid"], record["pid_start"]
    )
    report = openconnect.report_routes([_PRIVATE, _PUBLIC, _ADDRESS], env)
    assert report["hosts"][_PRIVATE] == {"address": _PRIVATE_IPS[0], "dev": "camp0"}
    (slicer,) = [c for c in calls() if c["program"] == "vpn-slice"]
    assert slicer["args"] == [
        "-v",
        "--no-fork",
        "--no-ns-hosts",
        "--no-host-names",
        "--name",
        f"tunnelholder-{entry[0]}",
    ]
    assert slicer["home"] == str(hosts_file.parent.parent)
    if setup[0] == "office":
        assert not (th_env[1] / "etc/hosts").exists()
    _successful(_command(run_th, setup, "down"))
    assert hosts_file.read_bytes() == _HOSTS
    assert state.load()["routes"] == {"default": "dev eth0"}
    assert records.read("campus", env) is None


def test_system_dns_only_publishes_the_missing_spelling(
    setup, th_env, state, run_th, monkeypatch
):
    _, env, _ = setup
    missing = _PUBLIC + "."
    body, hosts_file = _dns_fixture(setup, th_env, state, hosts=(_PUBLIC, missing))
    _fixture_resolver(monkeypatch, hosts_file)

    def answer(hosts, servers, device, holder_env, route):
        assert hosts == (missing,)
        return {missing: _PRIVATE_IPS}

    monkeypatch.setattr(openconnect, "_vpn_answers", answer)
    _start_dns(body, env)
    assert f"\t{_PUBLIC}\t" not in hosts_file.read_text()
    assert hosts_file.read_text().count(f"\t{missing}\t") == len(_PRIVATE_IPS)
    _successful(_command(run_th, setup, "down"))
    assert hosts_file.read_bytes() == _HOSTS


@pytest.mark.parametrize("after_preflight", [False, True])
def test_system_dns_unsafe_hosts_preserves_running_tunnel(
    setup, th_env, state, calls, run_th, after_preflight
):
    _, env, _ = setup
    _successful(_command(run_th, setup, "up"))
    prior = records.read("campus", env)
    before = len(calls())
    body, hosts_file = _dns_fixture(setup, th_env, state, hosts=(_PRIVATE,))
    body["replace"] = True
    if after_preflight:
        assert openconnect.preflight(body, env) == (True, [])
    hosts_file.write_bytes(_HOSTS + b"# edit\r\n")
    if after_preflight:
        with pytest.raises(ActionFailed, match="UTF-8.*LF"):
            _start_dns(body, env)
    else:
        result = _command(run_th, setup, "up", "campus", "--replace")
        assert result.returncode == 1 and "UTF-8" in result.stderr
    assert not any(c["program"] in _HELPERS for c in calls()[before:])
    assert not _kills(calls)
    assert records.read("campus", env) == prior
    assert records.match(prior, env).state == "running"


def test_system_dns_refuses_no_servers_after_login(setup, th_env, state, calls, run_th):
    _, env, _ = setup
    _, hosts_file = _dns_fixture(setup, th_env, state)
    _reply(state, "openconnect", setup_after=5)
    result = _command(run_th, setup, "up")
    assert result.returncode == 1
    assert "The VPN advertised no IPv4 DNS servers" in result.stderr
    assert any(c["program"] in _HELPERS for c in calls())
    assert not _route_adds(calls)
    assert hosts_file.read_bytes() == _HOSTS
    assert records.read("campus", env) is None
    assert not state.load()["interfaces"]


@pytest.mark.parametrize(
    ("address", "route", "problem"),
    [
        ("198.51.100.22", None, "route-loop"),
        ("10.77.0.25", "local dev lo", "route-conflict"),
        ("10.77.0.255", "broadcast dev eth0", "route-conflict"),
        ("10.77.0.25", "dev eth0", "route-conflict"),
        ("10.77.0.25", "dev tun1", "route-conflict"),
    ],
)
def test_system_dns_checks_all_targets_before_adding_routes(
    setup, th_env, state, calls, monkeypatch, address, route, problem
):
    _, env, _ = setup
    body, hosts_file = _dns_fixture(setup, th_env, state)
    if route is not None:
        state.update(lambda data: data["routes"].update({address: route}))
    monkeypatch.setattr(
        openconnect, "_vpn_answers", lambda *_: {_PRIVATE: (_PRIVATE_IPS[0], address)}
    )
    with pytest.raises(ActionFailed) as failure:
        _start_dns(body, env)
    assert [p.code for p in failure.value.problems] == [problem]
    assert not _route_adds(calls)
    routes = state.load()["routes"]
    assert routes.get(address) == route
    assert hosts_file.read_bytes() == _HOSTS
    assert records.read("campus", env) is None


def test_ordinary_conflict_is_refused_even_with_deferred_name(
    setup, th_env, state, calls, run_th
):
    _dns_fixture(setup, th_env, state)
    state.update(lambda data: data["routes"].update({_ADDRESS: "dev tun5"}))
    result = _command(run_th, setup, "up")
    assert result.returncode == 1
    assert "already routes through 'tun5'" in result.stderr
    assert not any(c["program"] in _HELPERS or c["program"] == "sudo" for c in calls())


@pytest.mark.parametrize(
    "failure", ["add", "uninstalled", "default", "resolver", "hosts-conflict"]
)
def test_system_dns_failure_removes_routes_and_entries(
    setup, th_env, state, calls, monkeypatch, failure
):
    _, env, _ = setup
    body, hosts_file = _dns_fixture(setup, th_env, state)
    original = _HOSTS
    code = "host-unresolved"
    if failure == "add":
        _reply(state, "ip route add", code=2, stderr="Operation not permitted")
        code = "route-failed"
    elif failure == "uninstalled":
        _reply(state, "ip route add", skip=True)
        code = "route-failed"
    elif failure == "default":
        _reply(state, "openconnect", vpn_dns=_DNS_IP, default_route=True)
        code = "default-route"
    elif failure == "resolver":
        _reply(state, "openconnect", vpn_dns=_DNS_IP, skip_disconnect=True)
    else:
        original += f"192.0.2.50 admin.example.edu {_PRIVATE}\n".encode()
        hosts_file.write_bytes(original)
        code = "hosts-file"
    _fixture_resolver(monkeypatch, hosts_file, read_file=False)
    monkeypatch.setattr(
        openconnect, "_vpn_answers", lambda *_: {_PRIVATE: _PRIVATE_IPS}
    )
    with pytest.raises(ActionFailed) as error:
        _start_dns(body, env)
    assert [p.code for p in error.value.problems] == [code]
    assert hosts_file.read_bytes() == original
    assert state.load()["routes"] == {"default": "dev eth0"}
    assert not state.load()["processes"]
    assert records.read("campus", env) is None
    if failure == "resolver":
        assert any(c["program"] == "sudo" and "remove" in c["args"] for c in calls())


def test_failed_mapping_rollback_can_be_recovered_by_down(
    setup, th_env, state, run_th, monkeypatch
):
    _, env, _ = setup
    body, hosts_file = _dns_fixture(setup, th_env, state)
    _reply(state, "openconnect", vpn_dns=_DNS_IP, skip_disconnect=True)
    monkeypatch.setattr(
        openconnect, "_vpn_answers", lambda *_: {_PRIVATE: _PRIVATE_IPS}
    )
    change = openconnect._hosts_change

    def deny_remove(env, action, *identities, **kwargs):
        if action == "remove":
            raise ActionFailed(Problem("hosts-file", "Fixture denied hosts cleanup."))
        change(env, action, *identities, **kwargs)

    monkeypatch.setattr(openconnect, "_hosts_change", deny_remove)
    with pytest.raises(ActionFailed) as error:
        _start_dns(body, env)
    assert [p.code for p in error.value.problems] == ["host-unresolved", "hosts-file"]
    record = records.read("campus", env)
    assert records.match(record, env).state == "gone"
    assert _PRIVATE in vpn_hosts.entries(hosts_file)
    assert state.load()["routes"] == {"default": "dev eth0"}
    _successful(_command(run_th, setup, "down"))
    assert hosts_file.read_bytes() == _HOSTS
    assert records.read("campus", env) is None


@pytest.mark.parametrize("old_state", ["running", "stale"])
def test_system_dns_rechecks_after_old_mapping_cleanup(
    setup, th_env, state, calls, run_th, monkeypatch, old_state
):
    _, env, home = setup
    body, hosts_file = _dns_fixture(setup, th_env, state)
    _reply(state, "openconnect", vpn_dns=_DNS_IP, skip_disconnect=True)
    _fixture_resolver(monkeypatch, hosts_file)
    responses = iter([_PRIVATE_IPS, ("10.77.1.3",)])

    def answer(hosts, servers, device, holder_env, route):
        assert hosts_file.read_bytes() == _HOSTS
        return {_PRIVATE: next(responses)}

    monkeypatch.setattr(openconnect, "_vpn_answers", answer)
    _start_dns(body, env)
    before = hosts_file.read_bytes()
    prior = records.read("campus", env)
    if old_state == "stale":
        State(state.root, home).signal([str(prior["pid"])], "KILL")
        assert records.match(prior, env).state == "gone"

    # A different tunnel cannot treat the old rows as a holder DNS answer.
    before_calls = len(calls())
    result = _command(run_th, setup, "up", "lab")
    assert result.returncode == 1
    assert "A temporary VPN hosts entry already claims" in result.stderr
    assert not any(c["program"] in _HELPERS for c in calls()[before_calls:])

    body["replace"] = old_state == "running"
    _reply(state, "openconnect-sso", code=1)
    options = ("--replace",) if body["replace"] else ()
    assert _command(run_th, setup, "up", "campus", *options).returncode == 1
    assert hosts_file.read_bytes() == before
    assert records.read("campus", env) == prior
    assert not _kills(calls)
    _start_dns(body, env)
    assert b"10.77.1.3" in hosts_file.read_bytes()
    assert _PRIVATE_IPS[0].encode() not in hosts_file.read_bytes()
    assert records.read("campus", env)["pid"] != prior["pid"]
    assert state.load()["routes"] == {
        "default": "dev eth0",
        _ADDRESS: "dev camp0",
        "10.77.1.3": "dev camp0",
    }


@pytest.mark.parametrize(
    "kind,mode", [("anyconnect", "namespace"), ("openvpn", "system")]
)
def test_stale_dns_owner_survives_a_change_of_mode_or_kind(
    setup, th_env, state, calls, monkeypatch, kind, mode
):
    _, env, home = setup
    body, hosts_file = _dns_fixture(setup, th_env, state)
    _reply(state, "openconnect", vpn_dns=_DNS_IP, skip_disconnect=True)
    _fixture_resolver(monkeypatch, hosts_file)
    monkeypatch.setattr(
        openconnect, "_vpn_answers", lambda *_: {_PRIVATE: _PRIVATE_IPS}
    )
    _start_dns(body, env)
    prior = records.read("campus", env)
    State(state.root, home).signal([str(prior["pid"])], "KILL")
    assert records.match(prior, env).state == "gone"
    body["mode"] = mode
    if kind == "openvpn":
        body["tunnel"].update(kind=kind, remotes=[["203.0.113.50", 1194, "udp"]])
    before = len(calls())
    running, problems = interface.preflight(body, env)
    assert not running and [p.code for p in problems] == ["hosts-conflict"]
    assert "th tunnel down campus" in problems[0].fix
    assert not any(c["program"] == "sudo" for c in calls()[before:])
    assert records.read("campus", env) == prior
    openconnect.stop("campus", env)
    assert hosts_file.read_bytes() == _HOSTS


def test_ordinary_dns_on_a_symlinked_system_hosts_file(th_env, monkeypatch):
    _, home = th_env
    target = home / "hosts.target"
    target.write_bytes(_HOSTS)
    link = home / "hosts.link"
    link.symlink_to(target)
    monkeypatch.setattr(openconnect.vpn_hook, "hosts_path", lambda _: link)
    monkeypatch.setattr(openconnect, "_addresses", lambda *_: (_PUBLIC_IP,))
    assert openconnect._managed_targets([_PUBLIC], None, {}) == {_PUBLIC: (_PUBLIC_IP,)}
    record = {
        "record": 3,
        "mode": "system",
        "interface": "camp0",
        "pid": 123,
        "pid_start": "456",
        "definition": {"kind": "anyconnect", "hosts": [_PUBLIC]},
    }
    assert not openconnect._remove_mappings(record, {})
    with pytest.raises(ActionFailed, match="Cannot read"):
        openconnect.vpn_hook._check_hosts_format(link)
    assert link.is_symlink() and target.read_bytes() == _HOSTS


def test_search_answer_alongside_other_tunnels_dotted_entry(
    setup, th_env, state, run_th, monkeypatch
):
    _, env, _ = setup
    body, path = _dns_fixture(setup, th_env, state, hosts=(_PUBLIC, _PRIVATE))
    owner = vpn_hosts.owner(1001, "th-other", 42, "510")
    vpn_hosts._publish(path, "a" * 32, owner, {_PUBLIC + ".": ["10.22.41.43"]})
    before = path.read_bytes()
    _fixture_resolver(monkeypatch, path)

    def answer(hosts, servers, device, holder_env, route):
        assert hosts == (_PRIVATE,)
        return {_PRIVATE: _PRIVATE_IPS}

    monkeypatch.setattr(openconnect, "_vpn_answers", answer)
    assert openconnect._managed_targets([_PUBLIC], None, env) == {
        _PUBLIC: (_PUBLIC_IP,)
    }
    _start_dns(body, env)
    _successful(_command(run_th, setup, "down"))
    assert path.read_bytes() == before
    monkeypatch.setattr(
        openconnect, "_addresses", lambda *_: (_PUBLIC_IP, "10.22.41.43")
    )
    with pytest.raises(ActionFailed, match="already claims"):
        openconnect._managed_targets([_PUBLIC], None, env)


def test_preflight_resolves_unclaimed_names_concurrently(th_env, monkeypatch):
    env, _ = th_env
    barrier = threading.Barrier(2, timeout=2)

    def missing(host, env):
        barrier.wait()
        return ()

    monkeypatch.setattr(openconnect, "_addresses", missing)
    assert openconnect._managed_targets([_PRIVATE, _PUBLIC], None, env) == {
        _PRIVATE: (),
        _PUBLIC: (),
    }


def test_transient_publication_cannot_supply_an_ordinary_answer(th_env, monkeypatch):
    env, home = th_env
    path = home / "etc/hosts"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(_HOSTS)
    os.utime(path, (1, 1))
    token = "a" * 32
    owner = vpn_hosts.owner(1001, "th-other", 42, "510")
    _fixture_resolver(monkeypatch, path)
    resolve = openconnect._addresses

    def transient(host, env):
        vpn_hosts._publish(path, token, owner, {host: list(_PRIVATE_IPS)})
        found = resolve(host, env)
        assert found == _PRIVATE_IPS
        vpn_hosts._remove(path, token, by_token=True)
        return found

    monkeypatch.setattr(openconnect, "_addresses", transient)
    with pytest.raises(ActionFailed, match="hosts file changed"):
        openconnect._managed_targets([_PRIVATE], None, env)
    assert path.read_bytes() == _HOSTS


def test_namespace_dns_refusal_is_unchanged(setup, th_env, state):
    _, env, _ = setup
    body, _ = _dns_fixture(setup, th_env, state)
    body["mode"] = "namespace"
    running, problems = openconnect.preflight(body, env)
    assert not running and [p.code for p in problems] == ["host-unresolved"]
