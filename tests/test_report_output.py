import json
import socket
from itertools import pairwise

import pytest
from standins.driver import State

from tunnelholder import __version__, paths
from tunnelholder.holder import records

# OP-2 and Report Output define the public JSON contract.
_ENVELOPE_FIELDS = {"tunnelholder", "command", "ok", "data", "problems"}
_PROBLEM_FIELDS = {"code", "message", "fix"}
_DATA_FIELDS = {
    "status": {
        "holders": {"name", "kind", "state", "version", "interface"},
        "tunnels": {
            "name",
            "kind",
            "holder",
            "state",
            "expected",
            "traffic",
            "interface",
            "since",
            "path",
            "region",
            "destinations",
        },
        "routes": {"alias", "destination", "via", "master", "connection", "pid", "age"},
        "keys": {"name", "fingerprint", "agent", "authorized"},
    },
    "check": {"checks": {"group", "subject", "result", "detail"}},
    "doctor": {"places": {"where", "system", "programs"}},
}
_PROGRAM_FIELDS = {
    "name",
    "required",
    "found",
    "version",
    "minimum",
    "known_good",
    "install",
}
_PROBLEM_CODES = {
    "alias-mismatch",
    "holder-missing",
    "holder-stopped",
    "holder-unreachable",
    "holder-version",
    "tunnel-down",
    "tunnel-other-mode",
    "tunnel-not-carried",
    "route-wrong-interface",
    "default-route-on-tunnel",
    "probe-failed",
    "tunnel-silent",
    "tailnet-not-running",
    "connection-closed",
    "key-locked",
    "login-refused",
    "program-missing",
    "program-outdated",
    "namespace-unavailable",
    "status-unavailable",
    "unknown-name",
}


def _write_config(env, config):
    path = paths.config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(config, encoding="utf-8")


@pytest.fixture
def campus(th_env, run_th, state, loopback_holder):
    env, _ = th_env
    holder = loopback_holder("vm")
    executable = (holder / "bin/openconnect").resolve()
    pid_file = holder / "campus.pid"
    holder_state = State(state.root, holder)

    def setup(data):
        data["instances"]["th-vm"] = {"status": "Running"}
        data["interfaces"]["camp0"] = "UP"
        data["routes"].update({"127.0.0.1": "dev camp0", "default": "dev eth0"})
        data["masters"]["lab-vm"] = 1200
        data["hosts"]["lab-vm"] = {"true": {}}
        return holder_state.start_process(
            data,
            [str(executable), "--interface", "camp0", "--pid-file", str(pid_file)],
        )

    record_env = {
        **env,
        "HOME": str(holder),
        "XDG_STATE_HOME": str(holder / ".local/state"),
    }
    record = records.make_record(
        {"name": "campus", "hosts": ["127.0.0.1"]},
        pid=int(state.update(setup)),
        executable=executable,
        interface="camp0",
        pid_file=pid_file,
        log=holder / "campus.log",
        user="alice",
        client="test",
        env=record_env,
    )
    records.write(record, record_env)

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        _write_config(
            env,
            f"""
[holder.vm]
kind = "lima"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"

[destination.lab]
host = "127.0.0.1"
port = {server.getsockname()[1]}
tunnel = "campus"
routes = ["vm"]
master = true
""",
        )
        installed = run_th("ssh", "install")
        assert installed.returncode == 0, installed.stderr
        yield holder


def _assert_read_only(calls, holder):
    holder_sessions = []
    for call in calls:
        program, args = call["program"], call["args"]
        assert program != "limactl" or "start" not in args, call
        assert program != "rc-service" or "start" not in args, call
        assert program != "tailscale" or "up" not in args, call
        assert program != "sudo", call
        if program in {"openconnect", "openconnect-sso", "gp-saml-gui"}:
            assert args == ["--version"], call
        if program == "ssh" and holder in args and "-G" not in args:
            if "-O" in args:
                assert args[args.index("-O") + 1] == "check", call
                continue
            holder_sessions.append(args)
            assert ("-o", "ControlMaster=no") in pairwise(args) or (
                "-oControlMaster=no" in args
            ), call
    assert holder_sessions


def _assert_fields(value, fields):
    assert isinstance(value, dict), value
    assert value.keys() == fields, value


def _assert_rows(rows, fields):
    assert isinstance(rows, list), rows
    for row in rows:
        _assert_fields(row, fields)


def _report(
    run_th,
    calls,
    command,
    *,
    holder="vm",
    namespace=None,
    exit_code=0,
    code=None,
    show=False,
):
    before = len(calls())
    result = run_th(command, "--json")
    _assert_read_only(calls()[before:], holder)
    assert result.returncode == exit_code, (result.stdout, result.stderr)

    if show:
        print(result.stdout, end="")
    report, end = json.JSONDecoder().raw_decode(result.stdout)
    assert result.stdout[end:] in {"", "\n"}, result.stdout
    _assert_fields(report, _ENVELOPE_FIELDS)
    assert report["command"] == command
    assert report["tunnelholder"] == __version__
    assert report["ok"] is (result.returncode == 0)

    data = report["data"]
    fields = _DATA_FIELDS[command]
    _assert_fields(data, fields.keys())
    for name, row_fields in fields.items():
        assert isinstance(data[name], list)
        for row in data[name]:
            if name == "places" and row["where"] == namespace:
                _assert_fields(row, row_fields | {"namespace"})
                _assert_fields(row["namespace"], {"available", "reason", "detail"})
            else:
                _assert_fields(row, row_fields)
    if command == "doctor":
        for place in data["places"]:
            _assert_rows(place["programs"], _PROGRAM_FIELDS)

    problems = report["problems"]
    _assert_rows(problems, _PROBLEM_FIELDS)
    assert bool(problems) is (result.returncode != 0), report
    if code is not None:
        assert [problem["code"] for problem in problems] == [code]
    for problem in problems:
        assert isinstance(problem["fix"], str) and problem["fix"].strip(), problem
        assert problem["code"] in _PROBLEM_CODES, result.stdout
    return data


def test_status_report(th_env, campus, run_th, calls):
    env, _ = th_env
    config = paths.config_path(env)
    with config.open("a", encoding="utf-8") as file:
        file.write('\n[key.alice]\nfile = "~/.ssh/alice"\n')

    data = _report(run_th, calls, "status")
    assert all(data.values())
    assert data["holders"][0]["state"] == "running"
    assert data["tunnels"][0]["state"] == "up"


def test_status_report_when_nothing_can_be_observed(
    th_env, loopback_holder, run_th, calls
):
    env, _ = th_env
    _write_config(
        env, '[holder.office]\nkind = "ssh"\nssh = "alice@office.example.org"\n'
    )
    holder = loopback_holder("office.example.org")
    agent = holder / ".local/bin/tunnelholder"
    agent.write_text("#!/bin/sh\nprintf '%s\\n' 'invalid JSON'\n", encoding="utf-8")

    _report(run_th, calls, "status", holder="alice@office.example.org", exit_code=1)


@pytest.mark.parametrize("healthy", [True, False], ids=["healthy", "failing"])
def test_check_report(campus, run_th, state, calls, healthy):
    if not healthy:
        state.update(lambda data: data["interfaces"].clear())

    data = _report(run_th, calls, "check", exit_code=0 if healthy else 1)
    results = {row["result"] for row in data["checks"]}
    assert results == ({"ok"} if healthy else {"ok", "fail", "skipped"})


@pytest.mark.parametrize("healthy", [True, False], ids=["healthy", "failing"])
def test_doctor_report(campus, run_th, calls, healthy):
    if not healthy:
        (campus / "bin/openconnect").unlink()

    data = _report(run_th, calls, "doctor", exit_code=0 if healthy else 1)
    client, holder = data["places"]
    assert client["programs"]
    programs = {program["name"]: program for program in holder["programs"]}
    assert programs["openconnect"]["found"] is healthy


def _record_reports(home):
    agent = home / ".local/bin/tunnelholder"
    shebang, original = agent.read_text(encoding="utf-8").splitlines()
    agent.write_text(
        f"""{shebang}
if [ "$1:$2" = "agent:report" ]; then
    IFS= read -r request
    printf '%s\\n' "$request" >> "$HOME/reports.jsonl"
    printf '%s' "$request" | {original.removeprefix("exec ")}
else
    {original}
fi
""",
        encoding="utf-8",
    )


def _requests(home):
    log = home / "reports.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    log.unlink()
    assert all(row["interface"] == 3 for row in rows)
    return rows


@pytest.fixture
def mixed_holders(th_env, run_th, state, loopback_holder):
    env, _ = th_env
    env["DISPLAY"] = ":99"
    office = loopback_holder("lab")
    plain = loopback_holder("plain")
    holder_env = {"HOME": str(office), "XDG_STATE_HOME": str(office / ".local/state")}
    state.update(
        lambda data: data["replies"].update(
            {
                "openconnect-sso": {
                    "stdout": "HOST=vpn.example.edu\nCOOKIE=fixture\n"
                    "FINGERPRINT=pin-sha256:abc\n"
                }
            }
        )
    )
    state.update(
        lambda data: data["hosts"].update(
            {
                alias: {"true": {}}
                for alias in ("cluster-office", "cluster-plain", "lan-office")
            }
        )
    )
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        _write_config(
            env,
            f"""
default_holder = "office"

[holder.office]
kind = "ssh"
ssh = "alice@lab"
vpn_mode = "namespace"

[holder.plain]
kind = "ssh"
ssh = "alice@plain"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"

[destination.cluster]
host = "127.0.0.1"
port = {port}
tunnel = "campus"
routes = ["office", "plain"]

[destination.lan]
host = "127.0.0.1"
port = {port}
routes = ["office"]
""",
        )
        for name in ("office", "plain"):
            result = run_th("tunnel", "up", "campus", "--on", name)
            assert result.returncode == 0, (result.stdout, result.stderr)
        result = run_th("ssh", "install")
        assert result.returncode == 0, result.stderr
        record = records.read("campus", holder_env)
        assert record["addresses"] == {"127.0.0.1": ["127.0.0.1"]}
        for home in (office, plain):
            _record_reports(home)
        yield office, plain, holder_env, record, port


@pytest.mark.parametrize(
    "fault, code, group",
    [
        (None, None, None),
        ("helper-gone", "tunnel-down", "tunnels"),
        ("unlisted-host", "tunnel-not-carried", "routing"),
        ("missing-route", "route-wrong-interface", "routing"),
        ("default-route", "default-route-on-tunnel", "routing"),
        ("namespace-probe", "probe-failed", "probes"),
        ("dns-answered", "probe-failed", "probes"),
        ("dns-silent", "tunnel-silent", "probes"),
    ],
    ids=[
        "healthy",
        "helper-gone",
        "unlisted-host",
        "missing-route",
        "default-route",
        "namespace-probe",
        "dns-answered",
        "dns-silent",
    ],
)
def test_namespace_health_reports(
    mixed_holders, state, run_th, calls, fault, code, group
):
    office, plain, holder_env, record, port = mixed_holders
    helper = str(record["helper"]["pid"])
    host = "127.0.0.1"
    if fault == "helper-gone":
        (office / "proc" / helper / "stat").unlink()
    elif fault == "unlisted-host":
        record["definition"]["hosts"] = []
        record["addresses"] = {}
        records.write(record, holder_env)
    elif fault == "missing-route":
        state.update(lambda data: data["namespaces"][helper]["routes"].clear())
    elif fault == "default-route":
        state.update(lambda data: data["namespaces"][helper]["default"].append("camp0"))
    dns = {"dns-answered": "answered", "dns-silent": "silent"}.get(fault)
    silent = fault == "namespace-probe" or dns is not None
    if silent:
        # Send the namespace's probe to an address where the same port is closed.
        record["addresses"][host] = ["127.0.0.2"]
        records.write(record, holder_env)
        state.update(
            lambda data: data["namespaces"][helper]["routes"].update(
                {"127.0.0.2": {"dev": "camp0", "host": True}}
            )
        )
        state.update(lambda data: data["namespaces"][helper].update(dns=dns))

    before = len(calls())
    result = run_th("tunnel", "status", "campus")
    _assert_read_only(calls()[before:], "alice@lab")
    assert result.returncode == 0, (result.stdout, result.stderr)
    # A silent destination leaves the tunnel up. Only a fault of its own degrades it.
    healthy = fault in {None, "namespace-probe", "dns-answered"}
    line = "up via camp0 (namespace)" if healthy else "degraded via camp0"
    unreachable = silent or fault in {"helper-gone", "unlisted-host"}
    if fault in {"namespace-probe", "dns-silent"}:
        line += ", traffic not confirmed"
    assert f"campus on office: {line}" in result.stdout.splitlines()
    office_section = result.stdout.split("campus on office: ", 1)[1].split(
        "campus on plain:", 1
    )[0]
    tcp_ok = fault in {None, "missing-route", "default-route"}
    assert f"  TCP {host}:{port}: {'ok' if tcp_ok else 'no response'}" in office_section
    office_requests = _requests(office)
    assert [r["context"] for r in office_requests] == [None, "campus"]
    assert [r["sections"] for r in _requests(plain)] == [
        ["tunnels"],
        ["routes", "probes"],
    ]
    assert office_requests[0]["sections"] == ["tunnels"]
    assert not office_requests[0]["hosts"] and not office_requests[0]["probes"]
    assert office_requests[1]["hosts"] == [host]
    assert office_requests[1]["probes"] == [[host, port]]
    assert office_requests[1]["tunnels"] == []

    show = fault in {None, "helper-gone"}
    status = _report(run_th, calls, "status", holder="alice@lab", show=show)
    assert [(t["holder"], t["state"], t["interface"]) for t in status["tunnels"]] == [
        ("office", "up" if healthy else "degraded", "camp0"),
        ("plain", "up", "camp0"),
    ]
    assert status["tunnels"][1]["traffic"] == "confirmed"
    observed = status["tunnels"][0]
    assert ("  VPN DNS: no response" in office_section) == (dns == "silent")
    assert ("  VPN DNS: ok" in office_section) == (dns == "answered")
    assert (observed["traffic"] == "confirmed") == (
        fault in {None, "default-route", "dns-answered"}
    )
    assert (observed["traffic"] == "unconfirmed") == (
        fault in {"namespace-probe", "dns-silent"}
    )
    assert observed["destinations"] == [
        {
            "name": "cluster",
            "host": host,
            "port": port,
            "optional": False,
            "result": "no response" if unreachable else "ok",
        }
    ]
    assert _requests(office) == office_requests
    assert [r["sections"] for r in _requests(plain)] == [
        ["tunnels"],
        ["routes", "probes"],
    ]

    checked = _report(
        run_th,
        calls,
        "check",
        holder="alice@lab",
        exit_code=int(code is not None),
        code=code,
        show=show,
    )
    failed = [r for r in checked["checks"] if r["result"] == "fail"]
    assert {r["group"] for r in failed} == ({group} if group else set())
    office_checked = _requests(office)
    assert office_checked[0]["sections"] == ["tunnels"]
    assert not office_checked[0]["hosts"] and not office_checked[0]["probes"]
    assert [r for r in office_checked if r["context"]] == (
        [] if fault == "helper-gone" else [office_requests[1]]
    )
    assert all(r["context"] is None for r in _requests(plain))
    if fault is None or silent:
        assert office_checked[-1]["context"] is None
        assert office_checked[-1]["sections"] == ["probes"]
        assert office_checked[-1]["probes"] == [[host, port]]
    if silent:
        probes = {
            r["subject"]: r["result"]
            for r in checked["checks"]
            if r["group"] == "probes"
        }
        assert probes == {
            "cluster-office": "fail",
            "cluster-plain": "ok",
            "lan-office": "ok",
        }

    if show:
        doctor = _report(
            run_th, calls, "doctor", holder="alice@lab", namespace="office", show=True
        )
        assert doctor["places"][1]["namespace"] == {
            "available": True,
            "reason": None,
            "detail": None,
        }
        assert [r["sections"] for r in _requests(office)] == [["namespace"]]
        assert [r["sections"] for r in _requests(plain)] == [["programs"]]
    if fault == "helper-gone":
        capability = {
            "available": False,
            "reason": "tun-denied",
            "detail": "permission denied",
        }
        state.update(
            lambda data: data["replies"].update({"netns capability": capability})
        )
        failed_doctor = _report(
            run_th,
            calls,
            "doctor",
            holder="alice@lab",
            namespace="office",
            exit_code=1,
            code="namespace-unavailable",
        )
        assert failed_doctor["places"][1]["namespace"] == capability


@pytest.mark.parametrize("mode", ["namespace", "system"])
def test_other_mode_report(th_env, mixed_holders, run_th, calls, mode):
    env, _ = th_env
    office, plain, _, _, _ = mixed_holders
    path = paths.config_path(env)
    text = path.read_text(encoding="utf-8")
    if mode == "namespace":
        host, target = plain, "plain"
        text = text.replace(
            'ssh = "alice@plain"', 'ssh = "alice@plain"\nvpn_mode = "namespace"'
        )
        running_mode = "system"
        sections = [["tunnels"]]
    else:
        host, target = office, "office"
        text = text.replace('vpn_mode = "namespace"', 'vpn_mode = "system"')
        (office / "bin/ip").unlink()
        running_mode = "namespace"
        sections = [["tunnels"]]
    path.write_text(text, encoding="utf-8")
    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    fix = f"th tunnel down campus --on {target}"
    result = run_th("tunnel", "status", "campus")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert (
        f"campus on {target}: running in {running_mode} mode; run {fix}"
        in result.stdout
    )
    assert [r["sections"] for r in _requests(host)] == sections
    status = _report(run_th, calls, "status", holder="alice@lab")
    assert {r["holder"]: r["state"] for r in status["tunnels"]}[target] == "degraded"
    assert [r["sections"] for r in _requests(host)] == sections
    result = run_th("check", "--json")
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert json.loads(result.stdout)["problems"] == [
        {
            "code": "tunnel-other-mode",
            "message": f"Tunnel 'campus' is running in {running_mode} mode "
            "on this holder.",
            "fix": fix,
        }
    ]
    requests = _requests(host)
    assert [r["sections"] for r in requests] == [["tunnels"]]
    assert all(
        r["context"] is None and not r["hosts"] and not r["probes"] for r in requests
    )
