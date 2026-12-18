import json
import os
import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from tunnelholder import cli, paths, run
from tunnelholder.errors import ActionFailed
from tunnelholder.errors import TestIsolation as IsolationError


def _probe(ctx):
    return {"config": ctx.config}


_PROBE = cli.Command(
    None,
    "probe",
    "probe isolation",
    f"{__name__}:_probe",
    "test",
    options=(cli.Option("--json", "write a JSON result"),),
)


@pytest.fixture
def isolated_env(th_env, monkeypatch):
    env, home = th_env
    for name in os.environ.keys() - env.keys():
        if name.startswith(("TUNNELHOLDER_", "XDG_")):
            monkeypatch.delenv(name)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return home


@pytest.mark.parametrize("json_mode", [False, True])
@pytest.mark.parametrize(
    "case",
    ["config", "marker", "state", "runtime", "ssh", "ssh-file", "proc"],
)
def test_bad_test_environment(
    isolated_env, tmp_path, monkeypatch, capsys, case, json_mode
):
    home = isolated_env
    outside = tmp_path.resolve()
    command = _PROBE
    if case == "config":
        path = outside / "config.toml"
        monkeypatch.setenv("TUNNELHOLDER_CONFIG", str(path))
    elif case == "marker":
        path = home / ".tunnelholder-test-home"
        path.unlink()
        # Isolation runs before a pending command's resolution, without a config hook.
        command = replace(
            command, handler="missing_test_module:probe", loads_config=False
        )
    elif case == "state":
        path = outside / "tunnelholder"
        monkeypatch.setenv("XDG_STATE_HOME", str(outside))
    elif case == "runtime":
        path = outside / "tunnelholder"
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(outside))
    elif case == "ssh":
        path = home / ".ssh"
        path.symlink_to(outside, target_is_directory=True)
    elif case == "ssh-file":
        path = home / ".ssh" / "config"
        path.parent.mkdir()
        path.symlink_to(outside / "nonexistent-config")
        command = replace(command, loads_config=False)
    else:
        path = outside / "proc"
        monkeypatch.setenv("TUNNELHOLDER_TEST_PROC", str(path))
    monkeypatch.setattr(
        cli, "_load_config", lambda path: pytest.fail("Config hook ran")
    )
    args = ["probe", "--json"] if json_mode else ["probe"]
    assert cli.main(args, commands=[command]) == 86
    captured = capsys.readouterr()
    if json_mode:
        report = json.loads(captured.out)
        assert report["command"] == "probe"
        assert report["ok"] is False
        (problem,) = report["problems"]
        assert problem["code"] == "test-isolation"
        assert not captured.err
        message = problem["message"]
    else:
        assert not captured.out
        message = captured.err
    assert str(path) in message
    assert "must" in message


def test_inside_home_passes(isolated_env, monkeypatch, capsys):
    home = isolated_env
    config = home / "config.toml"
    ssh = home / "ssh"
    ssh.mkdir()
    (home / ".ssh").symlink_to(ssh, target_is_directory=True)
    monkeypatch.setenv("TUNNELHOLDER_CONFIG", str(config))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setattr(cli, "_load_config", str)
    assert cli.main(["probe", "--json"], commands=[_PROBE]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"]
    assert report["data"] == {"config": str(config)}


def test_only_test_bin_is_searched(th_env, state, tmp_path):
    env, home = th_env
    for name in ("openconnect", "outside-only"):
        decoy = tmp_path / name
        decoy.write_text("#!/bin/sh\nexit 99\n")
        decoy.chmod(0o700)

    env = {**env, "PATH": str(tmp_path)}
    assert run.find_program("openconnect", [tmp_path], env=env) == str(
        home / "bin/openconnect"
    )
    assert run.find_program("outside-only", [tmp_path], env=env) is None
    assert run.run(["openconnect"], env=env, timeout=5).returncode == 0
    assert state.load()["processes"]
    with pytest.raises(ActionFailed) as failure:
        run.run(["outside-only"], env=env, timeout=5)
    assert failure.value.problems[0].code == "missing-program"


def test_switch_applies_with_custom_child_env(isolated_env, state, tmp_path):
    home = isolated_env
    decoy = tmp_path / "outside-only"
    decoy.write_text("#!/bin/sh\nexit 99\n")
    decoy.chmod(0o700)
    env = {"PATH": str(tmp_path), "HOME": str(tmp_path)}
    assert run.find_program("outside-only", env=env) is None
    assert run.find_program("openconnect", env=env) == str(home / "bin/openconnect")
    probe = (
        "import os; from tunnelholder import paths; "
        "print(paths.test_enabled(), os.environ['TUNNELHOLDER_TEST_WAIT'], "
        "paths.proc_root())"
    )
    child = run.run([sys.executable, "-c", probe], env=env, timeout=10)
    assert child.stdout == f"True 2 {(home / 'proc').resolve()}\n"
    with pytest.raises(ActionFailed) as failure:
        run.run(["outside-only"], env=env, timeout=5)
    assert failure.value.problems[0].code == "missing-program"
    assert run.run(["openconnect"], env=env, timeout=5).returncode == 0
    assert state.load()["processes"]
    assert (
        run.run(["sudo", "outside-only"], env=env, timeout=5, check=False).returncode
        == 127
    )


def test_accessors_only_apply_overrides_in_test_mode(th_env, tmp_path):
    env, home = th_env
    env = {**env, "TUNNELHOLDER_TEST_WAIT": "0.25"}
    assert paths.proc_root(env) == (home / "proc").resolve()
    assert paths.lock_interval(0.05, env) == 0.05
    env["TUNNELHOLDER_TEST_LOCK_INTERVAL"] = "1.5"
    assert paths.lock_interval(0.05, env) == 1.5
    assert paths.wait_limit(10, env) == 0.25

    env["TUNNELHOLDER_TEST_PROC"] = str(tmp_path)
    with pytest.raises(IsolationError) as failure:
        paths.proc_root(env)
    assert str(tmp_path) in str(failure.value)

    env["TUNNELHOLDER_TEST"] = "0"
    assert paths.proc_root(env) == Path("/proc")
    assert paths.wait_limit(10, env) == 10
    assert paths.lock_interval(0.05, env) == 0.05


def test_test_switch_variables_are_only_read_in_paths():
    source = Path(__file__).resolve().parents[1] / "src" / "tunnelholder"
    found = {}
    for directory, dirs, files in os.walk(source):
        dirs[:] = [
            name for name in dirs if name not in {"_archive", "archive", "_dev", "dev"}
        ]
        for name in files:
            if name.endswith(".py"):
                path = Path(directory) / name
                variables = set(
                    re.findall(r"\bTUNNELHOLDER_TEST\w*\b", path.read_text())
                )
                if variables:
                    found[path.relative_to(source).as_posix()] = variables
    assert found == {
        "paths.py": {
            "TUNNELHOLDER_TEST",
            "TUNNELHOLDER_TEST_LOCK_INTERVAL",
            "TUNNELHOLDER_TEST_NETNS",
            "TUNNELHOLDER_TEST_PROC",
            "TUNNELHOLDER_TEST_START",
            "TUNNELHOLDER_TEST_WAIT",
        }
    }
