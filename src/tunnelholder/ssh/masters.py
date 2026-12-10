"""Manage persistent OpenSSH connections."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from subprocess import CompletedProcess
from typing import TYPE_CHECKING

from .. import output, paths
from ..errors import ActionFailed, Problem
from ..run import run, ssh_command
from .render import render

if TYPE_CHECKING:
    from ..cli import Context

_PID = re.compile(r"Master running \(pid=([0-9]+)\)")
_ETIME = re.compile(r"(?:(?:(\d+)-)?(\d+):)?(\d{2}):(\d{2})")


@dataclass(frozen=True)
class MasterState:
    configured: bool
    pid: int | None = None
    age: int | None = None
    age_text: str = ""


def master_up(ctx: Context) -> None:
    """Open each requested shared connection that is down."""
    _manage(ctx, _up)


def master_down(ctx: Context) -> None:
    """Request closure and wait for each shared connection to go down."""
    _manage(ctx, _down)


def master_status(ctx: Context) -> None:
    """Inspect each requested shared connection."""
    _manage(ctx, _status, check_config=False)


def _aliases(ctx: Context) -> list[str]:
    if ctx.args.alias:
        return ctx.args.alias
    first_routes = {
        name: destination.routes[0]
        for name, destination in ctx.config.destinations.items()
        if destination.master
    }
    if not first_routes:
        return []
    return [
        alias.name
        for alias in render(ctx.config, ctx.env)
        if alias.origin.kind == "destination"
        and first_routes.get(alias.origin.name) == alias.origin.route
    ]


def _manage(
    ctx: Context,
    action: Callable[[Mapping[str, str], str], str],
    *,
    check_config: bool = True,
) -> None:
    problems = []
    for alias in _aliases(ctx):
        try:
            message = (
                action(ctx.env, alias)
                if not check_config or _configured(ctx.env, alias)
                else "no shared connection configured"
            )
            output.out(f"{alias}: {message}")
        except ActionFailed as error:
            problems.extend(
                Problem(problem.code, f"{alias}: {problem.message}", problem.fix)
                for problem in error.problems
            )
    if problems:
        raise ActionFailed(problems)


def _has_control_path(settings: str) -> bool:
    for line in settings.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and fields[0] == "controlpath":
            return fields[1].strip().lower() != "none"
    return False


def _ssh(
    env: Mapping[str, str],
    alias: str,
    *options: str,
    timeout: float = 5,
    capture: bool = True,
    check: bool = False,
) -> CompletedProcess[str]:
    argv, _ = ssh_command([*options, "--", alias], env)
    return run(argv, env=env, timeout=timeout, capture=capture, check=check)


def _configured(env: Mapping[str, str], alias: str) -> bool:
    return _has_control_path(_ssh(env, alias, "-G", check=True).stdout)


def _up(env: Mapping[str, str], alias: str) -> str:
    if _ssh(env, alias, "-O", "check").returncode == 0:
        return "already up"
    # A background master can keep captured pipes open after SSH returns.
    _ssh(env, alias, "-M", "-N", "-f", timeout=180, capture=False, check=True)
    return "opened"


def _down(env: Mapping[str, str], alias: str) -> str:
    wait = paths.wait_limit(5, env)
    _ssh(env, alias, "-O", "exit")
    deadline = time.monotonic() + wait
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            result = _ssh(env, alias, "-O", "check", timeout=remaining)
        except ActionFailed as error:
            if error.problems[0].code != "timeout":
                raise
            break
        if result.returncode != 0:
            return "closed"
        time.sleep(max(0, min(0.2, deadline - time.monotonic())))
    raise ActionFailed(
        Problem(
            "master-close-timeout",
            f"Timed out after {wait:g} s waiting for the master to close.",
        )
    )


def master_state(
    env: Mapping[str, str], alias: str, *, strict_age: bool = False
) -> MasterState:
    """Inspect a shared connection by its alias without opening a session."""
    if not _configured(env, alias):
        return MasterState(configured=False)
    result = _ssh(env, alias, "-O", "check")
    if result.returncode != 0:
        return MasterState(configured=True)
    match = _PID.search(result.stderr) or _PID.search(result.stdout)
    if match is None:
        raise ActionFailed(
            Problem("master-pid", "The running master did not report its process ID.")
        )
    try:
        elapsed = run(
            ["ps", "-o", "etime=", "-p", match[1]], timeout=5, env=env
        ).stdout.strip()
    except ActionFailed:
        if strict_age:
            raise
        elapsed = ""
    age = None
    if (match_age := _ETIME.fullmatch(elapsed)) is not None:
        days, hours, minutes, seconds = (
            int(field or 0) for field in match_age.groups()
        )
        age = ((days * 24 + hours) * 60 + minutes) * 60 + seconds
    return MasterState(configured=True, pid=int(match[1]), age=age, age_text=elapsed)


def _status(env: Mapping[str, str], alias: str) -> str:
    state = master_state(env, alias, strict_age=True)
    if not state.configured:
        return "no shared connection configured"
    if state.pid is None:
        return "down"
    return f"up pid {state.pid} age {state.age_text}"
