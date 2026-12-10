import time

import pytest

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.ssh.render import INCLUDE_LINE, render, render_text

CONFIG = """\
[holder.vm]
kind = "lima"
ssh_port = 2223

[destination.store]
host = "store.example.org"
master = true

[destination.office]
host = "office.example.org"

[destination.cluster]
host = "login.example.edu"
routes = ["vm", "direct"]
master = true
"""


@pytest.fixture
def master_home(th_env, state):
    env, home = th_env
    config_path = paths.config_path(env)
    config_path.parent.mkdir(parents=True)
    config_path.write_text(CONFIG, encoding="utf-8")
    config = load_config(config_path, env)

    include = paths.ssh_include_path(env)
    include.parent.mkdir(parents=True)
    include.write_text(render_text(config, env), encoding="utf-8")
    paths.ssh_config_path(env).write_text(
        f"{INCLUDE_LINE}\n"
        f"Host personal\n    ControlPath {home}/.ssh/personal.sock\n"
        "Host lab\n    ControlPath none\n"
        "Host campus\n    HostName campus.example.edu\n",
        encoding="utf-8",
    )
    hosts = {alias.name: {} for alias in render(config, env)}
    state.update(lambda data: data["hosts"].update({**hosts, "personal": {}}))
    return home


def test_up_opens_a_named_alias_once(master_home, run_th, state, calls):
    result = run_th("master", "up", "personal")
    assert (result.returncode, result.stdout) == (0, "personal: opened\n")
    masters = state.load()["masters"]
    assert set(masters) == {"personal"}

    result = run_th("master", "up", "personal")
    assert (result.returncode, result.stdout) == (0, "personal: already up\n")
    assert state.load()["masters"] == masters
    assert [call["args"][2:] for call in calls()] == [
        ["-G", "--", "personal"],
        ["-O", "check", "--", "personal"],
        ["-M", "-N", "-f", "--", "personal"],
        ["-G", "--", "personal"],
        ["-O", "check", "--", "personal"],
    ]


def test_up_continues_after_a_failed_launch(master_home, run_th, state):
    state.update(lambda data: data["hosts"].pop("cluster"))

    result = run_th("master", "up", "cluster", "office")
    assert result.returncode == 1
    assert "cluster:" in result.stderr
    assert result.stdout == "office: opened\n"
    assert set(state.load()["masters"]) == {"office"}


@pytest.mark.parametrize("verb", ["up", "down", "status"])
def test_no_control_path_is_skipped(master_home, run_th, calls, verb):
    result = run_th("master", verb, "lab", "campus")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "lab: no shared connection configured",
        "campus: no shared connection configured",
    ]
    assert [(call["program"], call["args"][2:]) for call in calls()] == [
        ("ssh", ["-G", "--", "lab"]),
        ("ssh", ["-G", "--", "campus"]),
    ]


def test_status_reads_pid_and_age(master_home, run_th, state, calls):
    state.update(lambda data: data["masters"].update(cluster=1200))
    result = run_th("master", "status", "cluster", "office")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "cluster: up pid 1200 age 00:42",
        "office: down",
    ]
    assert [
        (
            call["program"],
            call["args"][2:] if call["program"] == "ssh" else call["args"],
        )
        for call in calls()
    ] == [
        ("ssh", ["-G", "--", "cluster"]),
        ("ssh", ["-O", "check", "--", "cluster"]),
        ("ps", ["-o", "etime=", "-p", "1200"]),
        ("ssh", ["-G", "--", "office"]),
        ("ssh", ["-O", "check", "--", "office"]),
    ]


def test_defaults_use_the_first_route_of_each_marked_destination(
    master_home, run_th, calls
):
    result = run_th("master", "status")
    assert (result.returncode, result.stdout) == (0, "cluster-vm: down\nstore: down\n")
    assert [call["args"][2:] for call in calls()] == [
        ["-G", "--", "cluster-vm"],
        ["-O", "check", "--", "cluster-vm"],
        ["-G", "--", "store"],
        ["-O", "check", "--", "store"],
    ]


def test_status_fails_if_ssh_cannot_evaluate_config(master_home, run_th, calls):
    with (master_home / ".ssh/config").open("a", encoding="utf-8") as file:
        file.write("    InvalidOption yes\n")

    result = run_th("master", "status", "cluster", "store")
    assert result.returncode == 1
    assert result.stdout == ""
    assert "cluster:" in result.stderr
    assert "store:" in result.stderr
    assert [call["args"][2:] for call in calls()] == [
        ["-G", "--", "cluster"],
        ["-G", "--", "store"],
    ]


def test_down_polls_until_closed_and_continues_after_timeout(
    master_home, th_env, run_th, state, calls
):
    env, _ = th_env
    env["TUNNELHOLDER_TEST_WAIT"] = "1"
    state.update(lambda data: data["masters"].update(cluster=1200, store=1201))

    # Close store after its first check and leave cluster up.
    ssh = master_home / "bin/ssh"
    script = ssh.read_text(encoding="utf-8")
    script = script.replace(
        "from driver import main\n",
        f"""\
from pathlib import Path
from driver import main, State
state = State(Path({str(master_home)!r}))
args = sys.argv[1:]
if "-O" in args:
    alias = args[-1]
    operation = args[args.index("-O") + 1]
    if operation == "exit":
        state.record("ssh", args)
        raise SystemExit(0)
    if alias == "store" and any(call["args"] == args for call in state.calls()):
        state.update(lambda data: data["masters"].pop(alias))
""",
    )
    ssh.write_text(script, encoding="utf-8")

    started = time.monotonic()
    result = run_th("master", "down", "cluster", "store")
    assert time.monotonic() - started < 5
    assert result.returncode == 1
    assert result.stdout == "store: closed\n"
    assert (
        "cluster: Timed out after 1 s waiting for the master to close." in result.stderr
    )
    assert state.load()["masters"] == {"cluster": 1200}
    args = [call["args"][2:] for call in calls()]
    for alias in ("cluster", "store"):
        assert ["-O", "exit", "--", alias] in args
        assert args.count(["-O", "check", "--", alias]) >= 2
