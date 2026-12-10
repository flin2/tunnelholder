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
            "interface",
            "since",
            "path",
            "region",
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
    "tunnel-not-carried",
    "route-wrong-interface",
    "default-route-on-tunnel",
    "probe-failed",
    "tailnet-not-running",
    "connection-closed",
    "key-locked",
    "login-refused",
    "program-missing",
    "program-outdated",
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


def _report(run_th, calls, command, *, holder="vm", exit_code=0):
    before = len(calls())
    result = run_th(command, "--json")
    _assert_read_only(calls()[before:], holder)
    assert result.returncode == exit_code, (result.stdout, result.stderr)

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
        _assert_rows(data[name], row_fields)
    if command == "doctor":
        for place in data["places"]:
            _assert_rows(place["programs"], _PROGRAM_FIELDS)

    problems = report["problems"]
    _assert_rows(problems, _PROBLEM_FIELDS)
    assert bool(problems) is (result.returncode != 0), report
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
