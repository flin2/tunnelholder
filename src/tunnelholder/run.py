"""Run external programs with explicit arguments and time limits."""

import os
import pwd
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import paths
from .errors import ActionFailed, Problem


def run(
    argv: Sequence[str | os.PathLike[str]],
    *,
    timeout: float,
    input: str | bytes | None = None,
    env: Mapping[str, str] | None = None,
    capture: bool = True,
    check: bool = True,
    text: bool = True,
) -> subprocess.CompletedProcess:
    """Run a program; bytes input or output needs `text=False`."""
    program = os.fspath(argv[0])
    # A custom child environment must not leave the command's test mode.
    if env is not None and paths.test_enabled() and not paths.test_enabled(env):
        env = {**env, **paths.switch_env()}
    try:
        executable = None
        if "/" not in program:
            executable = find_program(program, env=os.environ if env is None else env)
            if executable is None:
                raise FileNotFoundError(program)
        return subprocess.run(
            argv,
            executable=executable,
            timeout=timeout,
            input=input,
            env=env,
            capture_output=capture,
            check=check,
            shell=False,
            text=text,
        )
    except FileNotFoundError as failure:
        raise ActionFailed(
            Problem(
                "missing-program",
                f"Program {program!r} was not found.",
                "Run th doctor.",
            )
        ) from failure
    except subprocess.TimeoutExpired as failure:
        raise ActionFailed(
            Problem(
                "timeout",
                f"Program {program!r} exceeded the {timeout:g}-second time limit.",
            )
        ) from failure
    except subprocess.CalledProcessError as failure:
        raise ActionFailed(
            Problem(
                "program-failed",
                f"Program {program!r} exited with code {failure.returncode}.",
            )
        ) from failure


def find_program(
    name: str,
    extra_dirs: Sequence[str | os.PathLike[str]] = (),
    *,
    before_path: Sequence[str | os.PathLike[str]] = (),
    env: Mapping[str, str] = os.environ,
) -> str | None:
    """Find an executable, with optional directories before and after PATH."""
    # As in run(), a custom environment must not leave the command's test mode.
    if paths.test_enabled() and not paths.test_enabled(env):
        env = os.environ
    if paths.test_enabled(env):
        home = env.get("HOME")
        if not home or "/" in name:
            return None
        try:
            resolved = Path(home).resolve()
            if not (resolved / "bin").resolve().is_relative_to(resolved):
                return None
        except (OSError, RuntimeError, ValueError):
            return None
        # The path as reached through HOME, which may lead through a symlink.
        return shutil.which(name, path=os.fspath(Path(home) / "bin"))
    if before_path:
        found = shutil.which(name, path=os.pathsep.join(map(os.fspath, before_path)))
        if found is not None:
            return found
    found = shutil.which(name, path=os.pathsep.join(os.get_exec_path(env)))
    if found is not None or not extra_dirs:
        return found
    return shutil.which(name, path=os.pathsep.join(map(os.fspath, extra_dirs)))


def ssh_command(
    args: Sequence[str], env: Mapping[str, str] | None = None
) -> tuple[list[str], bool]:
    """Report whether the command needs an explicit user configuration file."""
    env = os.environ if env is None else env
    home = env.get("HOME")
    if home is None or os.path.realpath(home) == os.path.realpath(
        pwd.getpwuid(os.getuid()).pw_dir
    ):
        return ["ssh", *args], False

    config = paths.ssh_config_path(env)
    return ["ssh", "-F", str(config) if config.exists() else os.devnull, *args], True
