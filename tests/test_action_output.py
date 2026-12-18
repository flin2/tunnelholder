import json
import os
import shlex
import sys

import pytest
from ssh.test_keys import _unlock
from ssh.test_keys import key_agent as key_agent
from test_report_output import _ENVELOPE_FIELDS, _PROBLEM_FIELDS

from tunnelholder import __version__, paths
from tunnelholder.holder import records

ACTION_FIELDS = {
    "config path": {"data": {"path", "exists"}},
    "holder start": {"data": {"holder"}},
    "holder stop": {"data": {"holder"}},
    "tunnel up": {"data": {"tunnel", "holder"}},
    "tunnel down": {"data": {"tunnel", "holder"}},
    "key lock": {"data": {"key"}},
    "master up": {"data": {"routes"}, "data.routes[]": {"alias", "result"}},
    "master down": {"data": {"routes"}, "data.routes[]": {"alias", "result"}},
}


def _assert_action(result, command, *, data, status=0, codes=()):
    assert result.returncode == status, (result.stdout, result.stderr)
    assert result.stdout.count("\n") == 1 and result.stdout.endswith("\n"), result
    envelope = json.loads(result.stdout)
    assert envelope.keys() == _ENVELOPE_FIELDS
    assert envelope["tunnelholder"] == __version__
    assert envelope["command"] == command
    assert envelope["ok"] is (status == 0)
    assert envelope["data"] == data
    if data:
        fields = ACTION_FIELDS[command]
        assert envelope["data"].keys() == fields["data"]
        for route in envelope["data"].get("routes", ()):
            assert route.keys() == fields["data.routes[]"]
    problems = envelope["problems"]
    assert isinstance(problems, list)
    assert tuple(problem["code"] for problem in problems) == codes
    for problem in problems:
        assert problem.keys() == _PROBLEM_FIELDS
    return problems


def _write_config(env, contents):
    path = paths.config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def _reply(state, command, **reply):
    state.update(lambda data: data["replies"].update({command: reply}))


@pytest.mark.parametrize("contents", [None, "[holder.local]\nkind = 'local'\n", "["])
def test_config_path(th_env, run_th, calls, contents):
    env, _ = th_env
    if contents is not None:
        _write_config(env, contents)
    path = paths.config_path(env)
    assert path.is_absolute()
    _assert_action(
        run_th("config", "path", "--json"),
        "config path",
        data={"path": str(path), "exists": contents is not None},
    )
    assert not calls()


def test_config_path_inaccessible_directory(th_env, run_th):
    env, home = th_env
    directory = home / "restricted"
    env["TUNNELHOLDER_CONFIG"] = str(directory / "config.toml")
    _write_config(env, '[holder.local]\nkind = "local"\n')
    directory.chmod(0)
    try:
        if os.access(directory, os.X_OK):
            pytest.skip("Directory search permission cannot be denied")
        _assert_action(
            run_th("config", "path", "--json"),
            "config path",
            status=2,
            codes=("config-read",),
            data={},
        )
    finally:
        directory.chmod(0o700)


@pytest.fixture
def lima_holder(th_env, state):
    env, _ = th_env
    _write_config(
        env, 'default_holder = "vm"\n[holder.vm]\nkind = "lima"\nstart_timeout = "2s"\n'
    )
    banner = {"stderr": "Accès réservé\n", "encoding": "latin-1"}
    state.update(lambda data: data["hosts"].update(vm={"true": banner}))


@pytest.mark.parametrize(
    ("verb", "initial", "end"),
    [("start", "Stopped", "Running"), ("stop", "Running", "Stopped")],
)
@pytest.mark.parametrize("fails", [False, True])
def test_holder_json(run_th, lima_holder, state, verb, initial, end, fails):
    state.update(lambda data: data["instances"].update({"th-vm": {"status": initial}}))
    if fails:
        _reply(state, f"limactl {verb}", code=12, stderr="Lima failure marker\n")
    _assert_action(
        run_th("holder", verb, "--json"),
        f"holder {verb}",
        data={} if fails else {"holder": "vm"},
        status=1 if fails else 0,
        codes=("lima-failed",) if fails else (),
    )
    assert state.load()["instances"]["th-vm"]["status"] == (initial if fails else end)


def test_holder_plain_output(run_th, lima_holder, state):
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Stopped"}})
    )
    running = "vm: Running, management SSH reachable.\n"
    for verb, line in [
        ("start", running),
        ("restart", running),
        ("stop", "vm: Stopped.\n"),
    ]:
        result = run_th("holder", verb)
        assert (result.returncode, result.stdout, result.stderr) == (0, line, "")


def test_master_actions(th_env, run_th, state):
    env, home = th_env
    _write_config(env, '[holder.local]\nkind = "local"\n')
    ssh_config = paths.ssh_config_path(env)
    ssh_config.parent.mkdir()
    ssh_config.write_bytes(
        f"Host new missing warm\n    ControlPath {home}/.ssh/%n.sock\n".encode()
        + b"Host isolated\n    ControlPath none\n"
        b"Host missing isolated\n    IdentityFile .ssh/cl\xe9\n"
    )

    def setup(data):
        data["hosts"].update(new={}, warm={})
        data["masters"]["warm"] = 900

    state.update(setup)
    _reply(state, "ssh -M -N -f new", stdout="openssh stdout marker\n")
    result = run_th("master", "up", "new", "missing", "warm", "--json")
    problems = _assert_action(
        result,
        "master up",
        status=1,
        codes=("program-failed",),
        data={
            "routes": [
                {"alias": "new", "result": "opened"},
                {"alias": "missing", "result": "failed"},
                {"alias": "warm", "result": "already up"},
            ]
        },
    )
    assert problems[0]["message"] == "missing: Program 'ssh' exited with code 255."
    assert result.stderr == "openssh stdout marker\n"

    _assert_action(
        run_th("master", "down", "warm", "isolated", "new", "--json"),
        "master down",
        data={
            "routes": [
                {"alias": "warm", "result": "closed"},
                {"alias": "isolated", "result": "no shared connection configured"},
                {"alias": "new", "result": "closed"},
            ]
        },
    )
    assert not state.load()["masters"]
    plain = run_th("master", "up", "new")
    assert (plain.returncode, plain.stdout, plain.stderr) == (
        0,
        "openssh stdout marker\nnew: opened\n",
        "",
    )


def test_key_lock(run_th, key_agent):
    _unlock(run_th)
    for _ in range(2):
        _assert_action(
            run_th("key", "lock", "--json"),
            "key lock",
            data={"key": "research"},
        )
        status = run_th("key", "status")
        assert status.returncode == 0, status.stderr
        assert "Not loaded." in status.stdout


@pytest.fixture
def tunnel_home(th_env, state):
    env, _ = th_env
    env.update(DISPLAY=":99", TUNNELHOLDER_TEST_WAIT="5")
    _write_config(
        env,
        """
default_holder = "local"

[holder.local]
kind = "local"

[holder.office]
kind = "ssh"
ssh = "alice@vm"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"
interface = "camp0"
extra_hosts = ["192.0.2.8"]
""",
    )
    _reply(
        state,
        "openconnect-sso",
        stdout="HOST=vpn.example.edu\nCOOKIE=fixture\nFINGERPRINT=pin-sha256:abc\n",
    )


def test_tunnel_start_program(run_th, th_env, tunnel_home):
    env, home = th_env
    env["TUNNELHOLDER_TEST_START"] = "start-tunnel"
    stub = home / "bin/start-tunnel"
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = campus ] && read -r host && [ "$host" = HOST=vpn.example.edu ]\n'
        "if [ $? != 0 ]; then exit 1; fi\n"
        'printf "start accepted\\n" > "$HOME/start-verdict"\n',
        encoding="utf-8",
    )
    stub.chmod(0o700)
    _assert_action(
        run_th("tunnel", "up", "campus", "--json"),
        "tunnel up",
        data={"tunnel": "campus", "holder": "local"},
    )
    assert (home / "start-verdict").read_text(encoding="utf-8") == "start accepted\n"


def test_tunnel_request_refused(run_th, th_env, tunnel_home, calls):
    _, home = th_env
    (home / "bin/openconnect").unlink()
    _assert_action(
        run_th("tunnel", "up", "campus", "--json"),
        "tunnel up",
        data={},
        status=1,
        codes=("missing-program",),
    )
    assert not {"sudo", "openconnect-sso"}.intersection(c["program"] for c in calls())


@pytest.mark.parametrize("holder", ["local", "office"])
@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
def test_tunnel_relay_and_replay(
    run_th, state, th_env, tunnel_home, loopback_holder, holder, json_mode
):
    env, _ = th_env
    holder_env = env
    options = ("--json",) if json_mode else ()
    if holder == "office":
        home = loopback_holder("vm")
        holder_env = {
            **env,
            "HOME": str(home),
            "XDG_STATE_HOME": str(home / ".local/state"),
        }
        launcher = home / ".local/bin/tunnelholder"
        launcher.write_text(
            "#!/bin/sh\n"
            'case "$1 $2" in\n'
            '  "agent start"|"agent stop")\n'
            '    printf "launcher %s stdout\\n" "$2"\n'
            '    printf "launcher %s stderr\\n" "$2" >&2;;\n'
            "esac\n"
            f'exec {shlex.quote(sys.executable)} -m tunnelholder "$@"\n',
            encoding="utf-8",
        )
        options += ("--on", holder)

    _reply(
        state,
        "sudo -v",
        stdout="sudo stdout\nerror: sudo replay\n",
        stderr="sudo stderr\n",
    )

    for verb, session in [("up", "start"), ("down", "stop")]:
        result = run_th("tunnel", verb, "campus", *options)
        stdout = ["sudo stdout", "error: sudo replay"]
        stderr = ["sudo stderr"]
        if holder == "office":
            stdout.insert(0, f"launcher {session} stdout")
            stderr.append(f"launcher {session} stderr")
        if json_mode:
            data = {"tunnel": "campus", "holder": holder}
            _assert_action(result, f"tunnel {verb}", data=data)
            for line in stdout + stderr:
                assert result.stderr.splitlines().count(line) == 1, result.stderr
            if verb == "up":
                again = run_th("tunnel", "up", "campus", *options)
                _assert_action(again, "tunnel up", data=data)
                assert "is already running." in again.stderr
                assert "sudo stdout" not in again.stderr
        else:
            assert result.returncode == 0, (result.stdout, result.stderr)
            assert result.stdout == "".join(f"{line}\n" for line in stdout)
            for line in stderr:
                assert result.stderr.splitlines().count(line) == 1, result.stderr
        record = records.read("campus", holder_env)
        if verb == "up":
            assert records.match(record, holder_env).state == "running"
        else:
            assert record is None


def test_usage_error(run_th):
    result = run_th("key", "lock", "--json", "--bogus")
    _assert_action(result, "key lock", status=2, codes=("usage",), data={})
    assert result.stderr.startswith("usage: th key lock ")
