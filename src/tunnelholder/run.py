"""Run external programs with explicit arguments and time limits."""

import errno
import fcntl
import os
import pwd
import select
import shutil
import signal
import subprocess
import termios
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TextIO

from . import paths
from .errors import ActionFailed, Problem

SSH_BATCH_OPTIONS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=10")


def _detach_terminal() -> None:
    flags = os.O_RDWR | os.O_NOCTTY
    try:
        terminal = os.open("/dev/tty", flags)
    except OSError as error:
        if error.errno == errno.ENXIO:
            return
        raise
    try:
        previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            fcntl.ioctl(terminal, termios.TIOCNOTTY)
        finally:
            signal.signal(signal.SIGHUP, previous)
    finally:
        os.close(terminal)

    try:
        remaining = os.open("/dev/tty", flags)
    except OSError as error:
        if error.errno == errno.ENXIO:
            return
        raise
    os.close(remaining)
    raise OSError("The controlling terminal is still attached.")


def no_input() -> None:
    """Give up the controlling terminal and disable askpass for this invocation."""
    try:
        _detach_terminal()
    except OSError:
        raise ActionFailed(
            Problem(
                "no-input-terminal",
                "--no-input could not give up the controlling terminal.",
                "Run the command without a controlling terminal, as a graphical "
                "front end does, or without --no-input.",
            )
        ) from None
    os.environ["SSH_ASKPASS_REQUIRE"] = "never"
    os.environ.pop("SUDO_ASKPASS", None)


def output_hung_up() -> bool:
    """Check for a closed reader on a holder session's output."""
    if os.isatty(1):
        return False
    poller = select.poll()
    # On macOS a zero mask installs no filter to report a pipe hangup.
    poller.register(1, select.POLLOUT)
    return any(
        events & (select.POLLHUP | select.POLLERR) for _, events in poller.poll(0)
    )


def run(
    argv: Sequence[str | os.PathLike[str]],
    *,
    timeout: float,
    input: str | bytes | None = None,
    stdin: int | None = None,
    env: Mapping[str, str] | None = None,
    capture: bool = True,
    stdout: TextIO | None = None,
    check: bool = True,
    text: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    """Run a program. Use `text=False` for bytes and `capture=False` to pass stdout."""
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
        return runner(
            argv,
            executable=executable,
            timeout=timeout,
            input=input,
            stdin=stdin,
            env=env,
            capture_output=capture,
            stdout=stdout,
            check=check,
            shell=False,
            text=text,
            # SSH output can include paths in the filesystem's original bytes.
            errors="surrogateescape" if capture and text else None,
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
