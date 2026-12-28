import json
import os
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from standins.driver import State

from tunnelholder import paths
from tunnelholder.config.load import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, provision, records
from tunnelholder.tunnel import handoff, login, netns, openconnect

ADDRESS = "192.0.2.8"
ANYCONNECT = "HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc\n"
GLOBALPROTECT = (
    "HOST=https://vpn.example.edu/portal:group\nUSER=alice\nCOOKIE=fixture\nOS=linux\n"
)
LOGIN_HELPERS = {"openconnect-sso", "gp-saml-gui"}


@dataclass
class Holder:
    name: str
    home: Path
    env: dict
    client_env: dict

    @property
    def config_path(self):
        return paths.config_path(self.client_env)

    def config(self):
        return load_config(self.config_path, env=self.client_env)

    def edit(self, old, new):
        text = self.config_path.read_text(encoding="utf-8")
        assert old in text
        self.config_path.write_text(text.replace(old, new), encoding="utf-8")

    def payload(self, replace=False):
        return interface.request_payload(
            self.config(), "campus", self.name, replace=replace
        )

    def session(self, verb, request=None, *, payload=None):
        return interface.run_session(
            self.config(),
            self.name,
            verb,
            request,
            payload=payload,
            env=self.client_env,
        )

    def record(self, name="campus"):
        return records.read(name, self.env)


def _reply(state, program, **reply):
    state.update(lambda data: data["replies"].update({program: reply}))


@pytest.fixture(params=["office", "local"])
def holder(request, th_env, loopback_holder, state):
    name = request.param
    if name == "local" and not sys.platform.startswith("linux"):
        pytest.skip("a local namespace-mode holder needs a Linux client")
    env, home = th_env
    env.update(DISPLAY=":99", TUNNELHOLDER_TEST_WAIT="5")
    if name == "office":
        home = loopback_holder("vm")
        holder_config = 'kind = "ssh"\nssh = "alice@vm"'
    elif name == "vm":
        home = loopback_holder("vm")
        holder_config = 'kind = "lima"'
    else:
        holder_config = 'kind = "local"'
    target = Holder(
        name,
        home,
        {**env, "HOME": str(home), "XDG_STATE_HOME": str(home / ".local/state")},
        env,
    )
    target.config_path.parent.mkdir(parents=True)
    target.config_path.write_text(
        f"""
default_holder = "{name}"

[holder.{name}]
{holder_config}
vpn_mode = "namespace"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"
extra_hosts = ["{ADDRESS}"]

[tunnel.lab]
kind = "anyconnect"
server = "vpn.example.edu"
extra_hosts = ["{ADDRESS}"]
""",
        encoding="utf-8",
    )
    _reply(state, "openconnect-sso", stdout=ANYCONNECT)
    _reply(state, "gp-saml-gui", stdout=GLOBALPROTECT)
    if name == "vm":
        probe = shlex.join(["exec", "/bin/sh", "-c", provision._TUN_PROBE])

        def running_vm(data):
            data["instances"]["th-vm"] = {"status": "Running"}
            data["hosts"][name][probe] = {"code": 0}

        state.update(running_vm)
    return target


@pytest.fixture
def namespace(holder, calls):
    yield holder
    assert {c["program"] for c in calls()}.isdisjoint({"sudo", "ip", "vpn-slice"})


def _ok(result):
    assert result.returncode == 0, (result.stdout, result.stderr)


def _launch_calls(calls):
    return [c for c in calls() if c["program"] == "openconnect" and "stdin" in c]


@pytest.mark.parametrize("kind", ["anyconnect", "globalprotect", "legacy_tls"])
def test_start_arguments(namespace, run_th, state, calls, kind, monkeypatch):
    holder = namespace
    if holder.name == "local":
        state_home = str(holder.home / "state $with a 'quote")
        holder.env["XDG_STATE_HOME"] = holder.client_env["XDG_STATE_HOME"] = state_home
    # A launcher is the program we run and the stand-in is the fake exe target.
    launcher = holder.home / "bin/openconnect"
    executable = launcher.parent / "implementation/openconnect"
    executable.parent.mkdir()
    launcher.rename(executable)
    launcher.write_text(
        f'#!/bin/sh\nexec {shlex.quote(str(executable))} "$@"\n', encoding="utf-8"
    )
    launcher.chmod(0o700)
    endpoint = "vpn.example.edu"
    if kind == "anyconnect":
        holder.edit(
            'interface = "camp0"', 'interface = "camp0"\nclient_version = "5.1"'
        )
        options = [
            "--cookie-on-stdin",
            "--protocol=anyconnect",
            "--servercert",
            "pin-sha256:abc",
            "--useragent",
            "AnyConnect Linux_64 5.1",
            "--version-string",
            "5.1",
        ]
    else:
        definition = 'kind = "globalprotect"\nuser = "alice"'
        if kind == "legacy_tls":
            definition += "\nlegacy_tls = true"
            # The stand-in rejects the start if this assignment is missing from its env.
            _reply(
                state,
                "openconnect",
                require_env={"OPENSSL_CONF": str(login._legacy_config(None))},
            )
        holder.edit(
            '[tunnel.campus]\nkind = "anyconnect"', f"[tunnel.campus]\n{definition}"
        )
        endpoint = "https://vpn.example.edu"
        options = [
            "--passwd-on-stdin",
            "--protocol=gp",
            "--user",
            "alice",
            "--os",
            "linux",
            "--usergroup",
            "portal:group",
        ]
    if sys.platform == "darwin" and kind != "anyconnect":
        # On macOS the client normally opens a WebKit window for GlobalProtect.
        # Substitute the scripted login while keeping the loopback holder sessions.
        def helper(_definition, *, env, resources):
            return [str(Path(env["HOME"]) / "bin/gp-saml-gui")], env

        monkeypatch.setattr(login, "helper_command", helper)
        assert (
            handoff.client_start(
                holder.config(),
                "campus",
                holder.name,
                replace=False,
                env=holder.client_env,
            )
            == 0
        )
    else:
        result = run_th("tunnel", "up", "campus")
        _ok(result)
        assert "Tunnel 'campus' is up." in result.stdout + result.stderr

    directory = paths.state_dir(holder.env) / "tunnels"
    ready = directory / "campus.helper"
    log, pid_file = directory / "campus.log", directory / "campus.pid"
    words = [
        sys.executable,
        "-P",
        "-m",
        "tunnelholder",
        "agent",
        "namespace",
        "campus",
        ADDRESS,
        "--device",
        "camp0",
        "--ready",
        str(ready),
    ]
    script = f"{shlex.join(['exec', *words])} >>{shlex.quote(str(log))} 2>&1"
    expected = [
        *options,
        "--script-tun",
        "--script",
        script,
        "--background",
        "--pid-file",
        str(pid_file),
        "--syslog",
        "--disable-ipv6",
        endpoint,
    ]
    (call,) = _launch_calls(calls)
    assert call["args"] == expected and call["stdin"] == "fixture\n"
    (helper,) = [c["args"] for c in calls() if c["program"] == "agent namespace"]
    assert helper[: len(words)] == words
    record = holder.record()
    assert record["record"] == record["interface_version"] == 3
    assert record["mode"] == "namespace"
    assert record["addresses"] == {ADDRESS: [ADDRESS]}
    assert record["helper"] == json.loads(ready.read_text(encoding="utf-8"))
    assert records.helper_state(record, holder.env) == "running"
    assert records.match(record, holder.env).state == "running"
    process = paths.proc_root(holder.env) / str(record["pid"])
    assert (
        record["executable"]
        == str(executable.resolve())
        == os.readlink(process / "exe")
    )
    assert record["executable"] != str(launcher.resolve())
    assert state.load()["processes"][str(record["pid"])]["pgrp"] != os.getpgrp()
    for folder in (paths.state_dir(holder.env), holder.home / "run"):
        for path in folder.rglob("*"):
            if path.is_file():
                assert b"fixture" not in path.read_bytes()
    print(json.dumps([str(launcher.resolve()), *call["args"]]))
    print(script)


def test_unavailable_before_login(namespace, run_th, state, calls):
    _reply(
        state,
        "netns capability",
        available=False,
        reason="tun-missing",
        detail="no tun",
    )
    status, reply = namespace.session("request", payload=namespace.payload())
    assert status == 1
    assert reply["problems"] == [
        {
            "code": "namespace-unavailable",
            "message": "Namespace mode is unavailable on this holder: "
            "tun-missing (no tun).",
            "fix": "Ask an administrator to load the tun module so that "
            "/dev/net/tun exists, or use another holder.",
        }
    ]
    assert run_th("tunnel", "up", "campus").returncode == 1
    assert not {c["program"] for c in calls()} & (LOGIN_HELPERS | {"agent namespace"})


def test_unresolved_before_login(namespace, run_th, calls):
    namespace.edit(ADDRESS, "unresolved.example.edu")
    status, reply = namespace.session("request", payload=namespace.payload())
    assert status == 1 and reply["problems"][0]["code"] == "host-unresolved"
    result = run_th("tunnel", "up", "campus")
    assert (
        result.returncode == 1
        and "Cannot resolve 'unresolved.example.edu'" in result.stderr
    )
    assert not {c["program"] for c in calls()} & LOGIN_HELPERS


def _seed_record(holder, state, mode):
    definition = holder.payload()["tunnel"]
    directory = paths.state_dir(holder.env) / "tunnels"
    pid_file = directory / "campus.pid"
    executable = (holder.home / "bin/openconnect").resolve()
    args = [str(executable), "--pid-file", str(pid_file)]
    options = {"mode": mode}
    if mode == "namespace":
        args.append("--script-tun")
    else:
        args.extend(("--interface", "camp0"))
    remote = State(state.root, holder.home)
    pid = int(remote.update(lambda data: remote.start_process(data, args)))
    if mode == "namespace":
        helper = int(remote.update(lambda data: remote.start_process(data, ["helper"])))
        options.update(
            helper={"pid": helper, "pid_start": str(helper)},
            addresses={ADDRESS: [ADDRESS]},
        )
    record = records.make_record(
        definition,
        pid=pid,
        executable=executable,
        interface="camp0",
        pid_file=pid_file,
        log=directory / "campus.log",
        user="fixture",
        client="test",
        env=holder.env,
        **options,
    )
    path = records.write(record, holder.env)
    return record, path


@pytest.mark.parametrize("requested", ["namespace", "system"])
@pytest.mark.parametrize("replace", [False, True])
def test_other_mode_refused_at_request_and_start(
    holder, run_th, state, calls, requested, replace
):
    existing = "system" if requested == "namespace" else "namespace"
    if requested == "system":
        holder.edit('vpn_mode = "namespace"', 'vpn_mode = "system"')
    payload = holder.payload(replace)
    status, before = holder.session("request", payload=payload)
    assert status == 0 and before["running"] is False
    start_id = before["request"]
    record, _ = _seed_record(holder, state, existing)
    (holder.home / "bin/vpn-slice").unlink()
    (holder.home / "proc/1/stat").unlink()
    checked_from = len(calls())
    message = f"Tunnel 'campus' is running in {existing} mode on this holder."
    status, reply = holder.session("request", payload=payload)
    assert status == 1 and reply["request"] is None and reply["running"] is False
    assert reply["problems"] == [
        {
            "code": "tunnel-other-mode",
            "message": message,
            "fix": "Run th tunnel down campus first, with --on and this holder's name.",
        }
    ]
    result = run_th("tunnel", "up", "campus", *(("--replace",) if replace else ()))
    assert result.returncode == 1
    assert f"{message}\nth tunnel down campus --on {holder.name}" in result.stderr

    argv = interface.session_args(
        holder.config(), holder.name, "start", start_id, env=holder.client_env
    )
    status = subprocess.run(
        argv, env=holder.client_env, capture_output=True, text=True, timeout=5
    )
    assert status.returncode == 1 and message in status.stderr
    assert records.match(record, holder.env).state == "running"
    assert {c["program"] for c in calls()[checked_from:]}.isdisjoint(
        LOGIN_HELPERS | {"kill", "sudo", "ip", "vpn-slice"}
    )


def test_two_tunnels_share_an_address(namespace, run_th, state):
    (namespace.home / "proc/1/stat").unlink()
    for program in ("sudo", "ip", "vpn-slice"):
        (namespace.home / "bin" / program).unlink()
    _ok(run_th("tunnel", "up", "campus"))
    _ok(run_th("tunnel", "up", "lab"))
    first, second = namespace.record(), namespace.record("lab")
    assert first["addresses"] == second["addresses"] == {ADDRESS: [ADDRESS]}
    assert first["helper"] != second["helper"]
    assert len(state.load()["namespaces"]) == 2


@pytest.mark.parametrize("holder", ["vm"], indirect=True)
def test_lima_namespace_start_check_status_and_stop(namespace, run_th):
    _ok(run_th("ssh", "install"))
    _ok(run_th("tunnel", "up", "campus", "--on", "vm"))
    assert namespace.record()["mode"] == "namespace"
    detail = run_th("tunnel", "status", "campus", "--on", "vm")
    _ok(detail)
    assert "campus on vm: up via camp0 (namespace)" in detail.stdout
    overview = run_th("status", "--json")
    _ok(overview)
    rows = [
        row
        for row in json.loads(overview.stdout)["data"]["tunnels"]
        if row["name"] == "campus"
    ]
    assert [(row["name"], row["holder"], row["state"]) for row in rows] == [
        ("campus", "vm", "up")
    ]
    with namespace.config_path.open("a", encoding="utf-8") as config:
        config.write(
            f'\n[destination.cluster]\nhost = "{ADDRESS}"\ntunnel = "campus"\n'
        )
    _ok(run_th("ssh", "install"))
    # The existing namespace route covers this address, which has no TCP listener.
    check = run_th("check", "cluster-vm", "--no-login", "--json")
    assert check.returncode == 1, (check.stdout, check.stderr)
    [problem] = json.loads(check.stdout)["problems"]
    assert problem["code"] == "probe-failed"
    _ok(run_th("tunnel", "down", "campus", "--on", "vm"))
    assert namespace.record() is None


@pytest.mark.parametrize(
    "scripted, code, message",
    [
        (
            {"helper": "none"},
            "helper-timeout",
            "The namespace helper for 'campus' did not start.",
        ),
        (
            {"routes": {}},
            "route-failed",
            f"Cannot find route for {ADDRESS} ({ADDRESS}) via camp0",
        ),
        (
            {"routes": {}, "ignore_first_int": True},
            "route-failed",
            f"Cannot find route for {ADDRESS} ({ADDRESS}) via camp0",
        ),
        (
            {"routes": {ADDRESS: {"dev": "camp0", "host": False}}},
            "route-failed",
            f"Cannot find route for {ADDRESS} ({ADDRESS}) via camp0",
        ),
        (
            {"default": ["camp0"]},
            "default-route",
            "The default route in the tunnel's namespace uses camp0.",
        ),
    ],
)
def test_failed_start_rolls_back(
    namespace, run_th, state, calls, scripted, code, message
):
    holder = namespace
    holder.env["TUNNELHOLDER_TEST_WAIT"] = holder.client_env[
        "TUNNELHOLDER_TEST_WAIT"
    ] = "2"
    ready = netns.ready_path("campus", holder.env)
    paths.private_dir(paths.private_dir(paths.state_dir(holder.env)) / "tunnels")
    ready.write_text("stale ready file", encoding="utf-8")
    _reply(state, "openconnect", **scripted)
    # Capture the holder's code as well as checking its CLI diagnostic and exit status.
    body = holder.payload()
    result = login.parse(ANYCONNECT, body["tunnel"])
    with pytest.raises(ActionFailed) as error:
        openconnect.start(body, result, holder.env)
    assert error.value.problems[0].code == code
    if scripted.get("ignore_first_int"):
        assert [p.code for p in error.value.problems] == [code, "stop-failed"]
        record = holder.record()
        assert record and records.match(record, holder.env).state == "running"
        assert netns.read_ready(ready, holder.env) == record["helper"]
        _ok(run_th("tunnel", "down", "campus"))
    else:
        outcome = run_th("tunnel", "up", "campus")
        assert outcome.returncode == 1 and message in outcome.stderr
    assert holder.record() is None and not ready.exists()
    data = state.load()
    assert data["processes"] == data["namespaces"] == {}
    assert (
        len([c for c in calls() if c["program"] == "kill" and c["args"][0] == "-INT"])
        == 2
    )


def test_silent_probe_keeps_tunnel_up(namespace, run_th):
    with namespace.config_path.open("a", encoding="utf-8") as config:
        config.write(
            f'\n[destination.cluster]\nhost = "{ADDRESS}"\nport = 1234\n'
            f'tunnel = "campus"\nroutes = ["{namespace.name}"]\n'
        )
    result = run_th("tunnel", "up", "campus")
    _ok(result)
    assert (
        f"Tunnel 'campus' is up, traffic not confirmed. "
        f"No TCP response from {ADDRESS}:1234." in result.stderr
    )
    assert records.match(namespace.record(), namespace.env).state == "running"


def test_record_write_failure_rolls_back(namespace, state, calls, monkeypatch):
    def write(_record, _env):
        raise OSError("cannot save the record")

    monkeypatch.setattr(records, "write", write)
    body = namespace.payload()
    with pytest.raises(ActionFailed, match="Cannot start 'campus'"):
        openconnect.start(body, login.parse(ANYCONNECT, body["tunnel"]), namespace.env)
    assert namespace.record() is None
    assert not netns.ready_path("campus", namespace.env).exists()
    data = state.load()
    assert data["processes"] == data["namespaces"] == {}
    assert len([c for c in calls() if c["program"] == "kill"]) == 1


def test_replace_waits_for_valid_login(namespace, run_th, state, calls):
    _ok(run_th("tunnel", "up", "campus"))
    old = namespace.record()
    _reply(state, "openconnect-sso", code=1)
    closed = run_th("tunnel", "up", "campus", "--replace")
    assert closed.returncode == 1
    assert namespace.record() == old
    assert records.match(old, namespace.env).state == "running"
    assert not [c for c in calls() if c["program"] == "kill"]
    _reply(state, "openconnect-sso", stdout=ANYCONNECT)
    _ok(run_th("tunnel", "up", "campus", "--replace"))
    new = namespace.record()
    assert new["pid"] != old["pid"] and new["helper"] != old["helper"]
    assert (
        records.match(old, namespace.env).state
        == records.helper_state(old, namespace.env)
        == "gone"
    )
    assert records.match(new, namespace.env).state == "running"
    assert [c["args"] for c in calls() if c["program"] == "kill"] == [
        ["-INT", str(old["pid"])]
    ]


def test_down_and_missing_ip(namespace, run_th, calls):
    _ok(run_th("tunnel", "up", "campus"))
    old = namespace.record()
    (namespace.home / "bin/ip").unlink()
    _ok(run_th("tunnel", "down", "campus"))
    assert [c["args"] for c in calls() if c["program"] == "kill"] == [
        ["-INT", str(old["pid"])]
    ]
    assert (
        records.match(old, namespace.env).state
        == records.helper_state(old, namespace.env)
        == "gone"
    )
    assert (
        namespace.record() is None
        and not netns.ready_path("campus", namespace.env).exists()
    )
    result = run_th("tunnel", "down", "campus")
    _ok(result)
    assert "Tunnel 'campus' is not running." in result.stdout + result.stderr


def test_down_never_signals_mismatch(namespace, run_th, calls):
    _ok(run_th("tunnel", "up", "campus"))
    record = namespace.record()
    cmdline = paths.proc_root(namespace.env) / str(record["pid"]) / "cmdline"
    cmdline.write_bytes(cmdline.read_bytes().replace(b"--script-tun\0", b""))
    result = run_th("tunnel", "down", "campus")
    assert result.returncode == 1 and "process identity mismatch" in result.stderr
    assert namespace.record() == record
    assert all(c["program"] != "kill" for c in calls())


def test_down_waits_for_helper_after_openconnect(namespace, run_th, calls, monkeypatch):
    _ok(run_th("tunnel", "up", "campus"))
    old = namespace.record()
    ready = netns.ready_path("campus", namespace.env)
    responses = iter(["running", "gone"])
    checked = []

    def helper_state(record, env):
        assert records.match(record, env).state == "gone"
        assert namespace.record() == old and ready.exists()
        checked.append(response := next(responses))
        return response

    monkeypatch.setattr(records, "helper_state", helper_state)
    openconnect.stop("campus", namespace.env)
    assert checked == ["running", "gone"]
    assert namespace.record() is None and not ready.exists()
    assert [c["args"] for c in calls() if c["program"] == "kill"] == [
        ["-INT", str(old["pid"])]
    ]


def test_version_one_stops_as_system(holder, run_th, state, calls):
    record, path = _seed_record(holder, state, "system")
    legacy = {
        key: value
        for key, value in record.items()
        if key not in {"mode", "helper", "addresses", "request"}
    }
    legacy.update(record=1, interface_version=1)
    path.write_text(json.dumps(legacy), encoding="utf-8")
    assert holder.record()["record"] == 1
    _ok(run_th("tunnel", "down", "campus"))
    assert [c["args"] for c in calls() if c["program"] == "sudo"] == [
        ["-v"],
        ["-n", "kill", "-INT", str(record["pid"])],
    ]
    assert records.match(record, holder.env).state == "gone"
    assert holder.record() is None


def _report(holder, sections, context=None, *, hosts=(), probes=()):
    status, reply = holder.session(
        "report",
        payload={
            "interface": 3,
            "context": context,
            "sections": sections,
            "tunnels": [],
            "hosts": list(hosts),
            "probes": list(probes),
        },
    )
    assert status == 0
    return reply


def test_report_namespace_and_tunnels(namespace, run_th, calls):
    holder = namespace
    assert _report(holder, ["namespace"]) == {
        "namespace": {
            "available": True,
            "reason": None,
            "detail": None,
            "programs": [
                {
                    "name": "openconnect",
                    "path": str(holder.home / "bin/openconnect"),
                    "version": "9.12",
                },
                {
                    "name": "openvpn",
                    "path": str(holder.home / "bin/openvpn"),
                    "version": "2.6.14",
                },
                {
                    "name": "tailscale",
                    "path": str(holder.home / "bin/tailscale"),
                    "version": "1.2.3",
                },
            ],
        }
    }
    _ok(run_th("tunnel", "up", "campus"))
    record = holder.record()

    def report():
        status, reply = holder.session(
            "report",
            payload={
                "interface": 3,
                "context": None,
                "sections": ["tunnels"],
                "tunnels": ["campus"],
                "hosts": [],
                "probes": [],
            },
        )
        assert status == 0
        return reply

    entry = {
        "name": "campus",
        "mode": "namespace",
        "record": record,
        "process": "running",
    }
    assert report() == {
        "tunnels": [{**entry, "helper": "running", "interface_present": True}]
    }
    helper = paths.proc_root(holder.env) / str(record["helper"]["pid"])
    (helper / "stat").unlink()
    before = len(calls())
    assert report() == {
        "tunnels": [{**entry, "helper": "gone", "interface_present": False}]
    }
    assert all(c["program"] != "netns" for c in calls()[before:])


def test_context_uses_only_recorded_addresses(namespace, run_th, state, calls):
    holder = namespace
    _ok(run_th("tunnel", "up", "campus"))
    record = holder.record()
    helper = record["helper"]
    # A report uses the snapshot in the record, even if a host has no DNS entry.
    listed, unlisted = "cluster.example.edu", "unlisted.example.edu"
    recorded = "Cluster.Example.edu"
    record["definition"]["hosts"] = [recorded]
    record["addresses"] = {recorded: [ADDRESS, "192.0.2.9"]}
    records.write(record, holder.env)
    state.update(
        lambda data: data["namespaces"][str(helper["pid"])]["routes"].update(
            {
                "192.0.2.9": {"dev": "camp0", "host": True},
            }
        )
    )
    probes = [[listed, 22], [unlisted, 22]]

    def report():
        return _report(
            holder,
            ["routes", "probes"],
            "campus",
            hosts=[listed, unlisted],
            probes=probes,
        )

    before = len(calls())
    expected_probes = [
        {"host": host, "port": port, "ok": False} for host, port in probes
    ]
    empty = {"address": None, "dev": None}
    assert report() == {
        "context": {"tunnel": "campus", "available": True},
        "routes": {
            "hosts": {listed: {"address": ADDRESS, "dev": "camp0"}, unlisted: empty},
            "default": [],
        },
        "probes": expected_probes,
    }
    assert [c["args"] for c in calls()[before:] if c["program"] == "netns"] == [
        [
            "inspect",
            str(helper["pid"]),
            helper["pid_start"],
            "camp0",
            "--dns",
            "--address",
            ADDRESS,
            "--address",
            "192.0.2.9",
            "--probe",
            f"{ADDRESS}:22",
            "--probe",
            "192.0.2.9:22",
        ]
    ]
    state.update(
        lambda data: data["namespaces"][str(helper["pid"])].update(dns="silent")
    )
    # Released clients refuse a reply with any other field at the top.
    reply = report()
    assert reply.keys() == {"context", "routes", "probes"}
    assert reply["context"]["dns"] == "silent"
    state.update(
        lambda data: data["namespaces"][str(helper["pid"])]["routes"].pop("192.0.2.9")
    )
    assert report()["routes"]["hosts"][listed] == {"address": ADDRESS, "dev": None}
    (paths.proc_root(holder.env) / str(helper["pid"]) / "stat").unlink()
    before = len(calls())
    unavailable = {
        "context": {"tunnel": "campus", "available": False},
        "routes": {"hosts": {listed: empty, unlisted: empty}, "default": []},
        "probes": expected_probes,
    }
    assert report() == unavailable
    _seed_record(holder, state, "system")
    assert report() == unavailable
    records.remove("campus", holder.env)
    assert report() == unavailable
    assert all(c["program"] != "netns" for c in calls()[before:])
