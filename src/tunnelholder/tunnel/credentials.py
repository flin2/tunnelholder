"""Collect OpenVPN credentials on the client before opening the start terminal."""

import getpass
import os
import signal
import subprocess
import sys
import termios
import warnings
from collections.abc import Mapping
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass

from ..config.model import Tunnel
from ..errors import ActionFailed, ConfigError, Problem
from . import ovpn


@dataclass(frozen=True, repr=False)
class Credentials:
    username: str
    password: str | None
    challenge: tuple[str, bool, str] | None
    code: str | None


def _no_terminal(name: str, field: str, *, no_input: bool = False) -> ActionFailed:
    reason = (
        "--no-input disables terminal input"
        if no_input
        else "standard input is not a terminal"
    )
    retry = " without --no-input" if no_input else ""
    return ActionFailed(
        Problem(
            "no-terminal",
            f"Tunnel {name!r} needs {field}, and {reason}.",
            f"Run the same th tunnel up command in a terminal{retry}. "
            "For a profile without a one-time code, you can also set user "
            "and password_command.",
        )
    )


def _prompt(name: str, field: str, text: str, *, echo: bool) -> str:
    if not sys.stdin.isatty():
        raise _no_terminal(name, field)
    while True:
        try:
            if echo:
                print(text, end="", file=sys.stderr, flush=True)
                value = input()
            else:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    value = getpass.getpass(text)
        except UnicodeError:
            raise ConfigError(
                Problem("openvpn-config", "Could not decode the OpenVPN login input.")
            ) from None
        except EOFError:
            raise ActionFailed(
                Problem("interrupted", "Tunnel start interrupted.")
            ) from None
        except getpass.GetPassWarning:
            raise _no_terminal(name, field) from None
        if value:
            return value


def _command_error(name: str, reason: str) -> ActionFailed:
    return ActionFailed(
        Problem(
            "password-command",
            f"The password command for tunnel {name!r} {reason}.",
            "Run the command yourself to check it, or remove password_command "
            "to type the password.",
        )
    )


@contextmanager
def _command_terminal():
    # getpass opens the controlling terminal even with redirected stdin.
    with ExitStack() as cleanup:
        try:
            tty = cleanup.enter_context(open(os.ctermid(), "rb", buffering=0))
        except OSError:
            # An attached terminal need not be our controlling terminal.
            if not os.isatty(0):
                yield None
                return
            fd, foreground = 0, None
        else:
            fd = tty.fileno()
            foreground = os.tcgetpgrp(fd)
            if foreground != os.getpgrp():
                raise OSError("Cannot take a background terminal")

        settings = termios.tcgetattr(fd)
        when = termios.TCSAFLUSH
        try:
            yield fd if foreground is not None else None
            when = termios.TCSANOW
        finally:
            # The CLI is in the background while reclaiming the terminal.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTOU})
            try:
                if foreground is not None:
                    os.tcsetpgrp(fd, foreground)
                termios.tcsetattr(fd, when, settings)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def _end_command(child):
    # While the leader is unreaped its group ID cannot be reused.
    if child.returncode is None:
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(child.pid, signal.SIGKILL)


def _command_output(command, env, defer, *, no_input):
    with ExitStack() as cleanup:
        with defer():
            terminal = None if no_input else cleanup.enter_context(_command_terminal())
            child = cleanup.enter_context(
                subprocess.Popen(
                    command,
                    env=env,
                    stdin=subprocess.DEVNULL if no_input else None,
                    stdout=subprocess.PIPE,
                    process_group=0,
                )
            )
            cleanup.callback(_end_command, child)
            if terminal is not None:
                os.tcsetpgrp(terminal, child.pid)
                # An early terminal operation may have stopped on SIGTTIN or SIGTTOU.
                with suppress(ProcessLookupError, PermissionError):
                    os.killpg(child.pid, signal.SIGCONT)
        # Read before waiting so cancellation can still stop a wrapper's children.
        output = child.stdout.read()
        return child.wait(), output


def run_password_command(
    name: str,
    command: tuple[str, ...],
    *,
    env: Mapping[str, str],
    defer=nullcontext,
    no_input: bool = False,
) -> str:
    """Read the local command's first output line, honoring the input policy."""
    try:
        status, output = _command_output(command, env, defer, no_input=no_input)
    except (OSError, ValueError, termios.error):
        raise _command_error(name, "could not be run") from None
    return password_output(name, status, output)


def password_output(name: str, status: int, output: bytes) -> str:
    if status == -signal.SIGINT:
        raise ActionFailed(Problem("interrupted", "Tunnel start interrupted."))
    if status:
        raise _command_error(name, f"exited with status {status}")
    line, newline, _ = output.partition(b"\n")
    if newline:
        line = line.removesuffix(b"\r")
    if not line:
        raise _command_error(name, "printed no password")
    try:
        return line.decode("utf-8")
    except UnicodeDecodeError:
        raise _command_error(name, "printed a password that is not UTF-8") from None


def collect(
    name: str,
    tunnel: Tunnel,
    challenge: tuple[str, bool, str] | None,
    *,
    env: Mapping[str, str],
    defer=nullcontext,
    ask_code: bool = True,
    no_input: bool = False,
) -> tuple[Credentials, str]:
    """Return the private client credentials and the password for this start."""
    if no_input:
        if not tunnel.user:
            raise _no_terminal(name, "a username", no_input=True)
        if tunnel.password_command is None:
            raise _no_terminal(name, "a password", no_input=True)
        if challenge is not None and ask_code:
            raise _no_terminal(name, "a one-time code", no_input=True)

    username = tunnel.user or _prompt(
        name, "a username", f"Username for {name}: ", echo=True
    )
    typed_password = None
    if tunnel.password_command is None:
        typed_password = _prompt(
            name, "a password", f"Password for {name}: ", echo=False
        )
        password = typed_password
    else:
        password = run_password_command(
            name, tunnel.password_command, env=env, defer=defer, no_input=no_input
        )

    code = None
    checked = password
    if challenge is not None:
        text, echo, form = challenge
        if ask_code:
            code = _prompt(name, "a one-time code", f"{text} ", echo=echo)
        try:
            checked = ovpn.compose_password(password, code or "", form)
        except UnicodeEncodeError:
            raise ConfigError(
                Problem("openvpn-config", "The OpenVPN password or code is not UTF-8.")
            ) from None
    try:
        ovpn.build_input("", username, checked)
    except ActionFailed as failure:
        if any(problem.code != "openvpn-config" for problem in failure.problems):
            raise
        raise ConfigError(failure.problems) from None
    return Credentials(username, typed_password, challenge, code), checked
