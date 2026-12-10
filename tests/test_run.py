import ast
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tunnelholder import run
from tunnelholder.errors import ActionFailed


def test_missing_program(tmp_path):
    name = tmp_path / "missing-program"
    with pytest.raises(ActionFailed) as failure:
        run.run([name], timeout=5)

    (problem,) = failure.value.problems
    assert problem.code == "missing-program"
    assert str(name) in problem.message
    assert "th doctor" in problem.fix


def test_timeout():
    with pytest.raises(ActionFailed) as failure:
        run.run(
            [sys.executable, "-c", "from time import sleep; sleep(0.5)"], timeout=0.05
        )

    (problem,) = failure.value.problems
    assert problem.code == "timeout"
    assert sys.executable in problem.message
    assert "0.05" in problem.message


def test_failed_program():
    argv = [sys.executable, "-c", "raise SystemExit(7)"]
    with pytest.raises(ActionFailed) as failure:
        run.run(argv, timeout=5, check=True)

    (problem,) = failure.value.problems
    assert problem.code == "program-failed"
    assert "7" in problem.message
    assert run.run(argv, timeout=5, check=False).returncode == 7


def test_run_with_input_and_env():
    argv = [
        sys.executable,
        "-c",
        "import os, sys; print(os.environ['LABEL'], sys.stdin.read())",
    ]
    completed = run.run(argv, timeout=5, input="data", env={"LABEL": "test"})
    assert completed.stdout == "test data\n"
    assert completed.stderr == ""
    completed = run.run(argv[:2] + ["print('text')"], timeout=5)
    assert completed.stdout == "text\n"
    completed = run.run(
        argv, timeout=5, input=b"data", env={"LABEL": "test"}, text=False
    )
    assert completed.stdout == b"test data\n"
    assert completed.stderr == b""


def test_run_inherits_output(capfd):
    completed = run.run(
        [sys.executable, "-c", "print('inherited')"], timeout=5, capture=False
    )
    assert completed.stdout is None
    assert completed.stderr is None
    assert capfd.readouterr().out == "inherited\n"


def test_find_program(tmp_path, monkeypatch):
    path, first, second = [tmp_path / name for name in ("path", "first", "second")]
    for directory in (path, first, second):
        directory.mkdir()
        program = directory / "program"
        program.write_text("#!/bin/sh\nexit 0\n")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(path))

    assert run.find_program("program", (first, second)) == str(path / "program")
    (path / "program").chmod(0o644)
    assert run.find_program("program", (first, second)) == str(first / "program")
    assert run.find_program("program", (second, first)) == str(second / "program")
    assert run.find_program("missing", (first, second)) is None


def test_find_program_before_path(tmp_path, monkeypatch):
    first, second, path, extra = [
        tmp_path / name for name in ("first", "second", "path", "extra")
    ]
    for directory in (first, second, path, extra):
        directory.mkdir()
        (directory / "program").touch(mode=0o700)
    monkeypatch.delenv("TUNNELHOLDER_TEST", raising=False)
    monkeypatch.setenv("PATH", str(path))

    options = {"before_path": (first, second), "extra_dirs": (extra,)}
    for directory in (first, second, path, extra):
        program = directory / "program"
        assert run.find_program("program", **options) == str(program)
        program.chmod(0o600)
    assert run.find_program("program", **options) is None


def test_find_program_ignores_before_path_in_test_mode(tmp_path, th_env):
    env, home = th_env
    for name in ("openconnect", "outside-only"):
        (tmp_path / name).touch(mode=0o700)
    options = {"before_path": (tmp_path,), "env": env}
    assert run.find_program("openconnect", **options) == str(home / "bin/openconnect")
    assert run.find_program("outside-only", **options) is None


@pytest.fixture
def password_home(tmp_path, monkeypatch):
    home = tmp_path / "user"
    home.mkdir()
    monkeypatch.setattr(
        run.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(home))
    )
    return home


def test_ssh_uses_default_for_equal_homes(password_home, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(password_home, target_is_directory=True)
    args = ["-v", "vm"]
    for env in ({}, {"HOME": str(password_home)}, {"HOME": str(link)}):
        assert run.ssh_command(args, env) == (["ssh", *args], False)


@pytest.mark.parametrize("config_exists", [False, True])
def test_ssh_uses_explicit_config_for_other_home(
    password_home, tmp_path, config_exists
):
    home = tmp_path / "test-home"
    config = home / ".ssh" / "config"
    if config_exists:
        config.parent.mkdir(parents=True)
        config.touch()

    args = ["-v", "vm"]
    expected_path = str(config) if config_exists else os.devnull
    assert run.ssh_command(args, {"HOME": str(home)}) == (
        ["ssh", "-F", expected_path, *args],
        True,
    )


def test_source_does_not_run_programs_through_shell():
    source = Path(__file__).resolve().parents[1] / "src" / "tunnelholder"
    for root, dirs, files in os.walk(source):
        dirs[:] = [
            name for name in dirs if name not in {"_archive", "archive", "_dev", "dev"}
        ]
        for name in files:
            if not name.endswith(".py"):
                continue
            path = Path(root) / name
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Call):
                    assert not any(
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    ), (path, node.lineno)
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    assert (node.value.id, node.attr) != ("os", "system"), (
                        path,
                        node.lineno,
                    )
