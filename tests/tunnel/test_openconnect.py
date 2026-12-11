import os
import shlex
import socket
import stat
import sys
import threading
from contextlib import nullcontext

import pytest

from tunnelholder import paths
from tunnelholder.config.load import load_config
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import commands, openconnect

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
        holder_env.update(HOME=str(host), XDG_STATE_HOME=str(host / ".local/state"))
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
        ("dns", "Cannot resolve 'cluster.example.edu' to IPv4"),
    ],
)
def test_refused_before_login(setup, run_th, th_env, state, calls, problem, expected):
    _, _, holder_home = setup
    env, _ = th_env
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
    else:
        path = paths.config_path(env)
        path.write_text(
            path.read_text().replace(_ADDRESS, "cluster.example.edu"), encoding="utf-8"
        )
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
        assert f"127.0.0.1:{number}" in result.stderr and "degraded" in result.stderr
        record = records.read("campus", holder_env)
        assert records.match(record, holder_env).state == "running"


def test_closed_probe_reports_degraded(setup, th_env, state, monkeypatch, capsys):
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
    assert "degraded" in capsys.readouterr().err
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
        commands.VpnObservation(
            {**running, "interface_present": True, "mode": "system"},
            report,
            [],
            holder_mode="system",
        ),
    )
    assert "campus on local: degraded via camp0" in capsys.readouterr().out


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
    assert len(report_sessions) == 1
    assert "ControlMaster=no" in report_sessions[0]["args"]
    assert "-T" in report_sessions[0]["args"]

    config = load_config(paths.config_path(env), env=env)
    code, report = interface.run_session(
        config,
        holder,
        "report",
        payload={
            "interface": 2,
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
