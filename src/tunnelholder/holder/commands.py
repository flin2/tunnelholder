"""Command handlers for the holder lifecycle and provisioning."""

import sys
from typing import TYPE_CHECKING

from .. import __version__, output, run
from ..config import schema
from ..errors import ActionFailed, ConfigError, Problem
from . import interface, lima
from .provision import (
    UPDATER_TIMEOUT,
    _remote,
    _require_success,
    provision_holder,
    update_holder,
)

if TYPE_CHECKING:
    from ..cli import Context


def _holder_name(ctx: "Context", *, lima_only: bool = True) -> str:
    name = ctx.args.name if ctx.args.name is not None else ctx.config.default_holder
    if name is None:
        raise ConfigError(
            Problem(schema.MISSING_HOLDER, "No default holder is configured.")
        )
    holder = ctx.config.holders.get(name)
    if holder is None:
        raise ConfigError(Problem(schema.MISSING_HOLDER, f"Unknown holder {name!r}."))
    if lima_only and holder.kind != "lima":
        raise ConfigError(
            Problem(
                schema.INVALID_VALUE,
                f"{ctx.command} requires a Lima holder. "
                f"Holder {name!r} has kind {holder.kind!r}.",
            )
        )
    return name


def create(ctx: "Context") -> None:
    lima.create_instance(ctx.config, _holder_name(ctx), ctx.env)
    provision(ctx)


def start(ctx: "Context", *, restart: bool = False) -> dict[str, str]:
    name = _holder_name(ctx)
    lima.start_instance(ctx.config, name, ctx.env, restart=restart)
    if not ctx.json:
        output.out(f"{name}: Running, management SSH reachable.")
    return {"holder": name}


def stop(ctx: "Context") -> dict[str, str]:
    name = _holder_name(ctx)
    lima.stop_instance(ctx.config, name, ctx.env)
    if not ctx.json:
        output.out(f"{name}: Stopped.")
    return {"holder": name}


def restart(ctx: "Context") -> None:
    start(ctx, restart=True)


def status(ctx: "Context") -> None:
    name = _holder_name(ctx, lima_only=False)
    holder = ctx.config.holders[name]
    if holder.kind == "lima":
        state = lima.instance_state(name, ctx.env)
        if state is None:
            raise ActionFailed(lima.instance_state_problem(name, state))
        output.out(f"{name}: {state}")
        if state != "Running":
            return
    reachable = lima.probe_holder(ctx.config, name, ctx.env)
    output.out(f"{name}: {'reachable' if reachable else 'unreachable'}")
    if reachable:
        try:
            code, reply = interface.run_session(
                ctx.config, name, "hello", read_only=True, timeout=10, env=ctx.env
            )
        except ActionFailed as error:
            problem = error.problems[0]
            output.note(problem.message)
            if problem.fix is not None:
                output.note(problem.fix)
            return
        if code == 0 and reply is not None and isinstance(reply.get("version"), str):
            output.out(
                f"{name}: TunnelHolder {reply['version']}, "
                f"interface {reply['interface']}"
            )


def provision(ctx: "Context") -> None:
    name = _holder_name(ctx, lima_only=False)
    provision_holder(ctx.config, name, ctx.env)
    output.out(f"{name}: TunnelHolder {__version__} ready.")


def update(ctx: "Context") -> None:
    name = _holder_name(ctx, lima_only=False)
    if update_holder(ctx.config, name, ctx.env):
        output.out(f"{name}: Updated to TunnelHolder {__version__}.")
    else:
        output.out(f"{name}: TunnelHolder {__version__} is current.")
    _update_tailnet(ctx, name)


def _update_tailnet(ctx: "Context", name: str) -> None:
    kind = ctx.config.holders[name].kind
    if kind == "local":
        if run.find_program("tailscale", env=ctx.env) is None:
            output.out(f"{name}: Tailscale is not installed.")
            return
        result = run.run(["tailscale", "version"], timeout=10, env=ctx.env)
        version = result.stdout.partition("\n")[0]
    else:
        target, options = interface.ssh_options(
            ctx.config, name, read_only=kind != "lima", env=ctx.env
        )
        result = _remote(target, options, "tailscale version", ctx.env)
        if result.returncode == 127:
            output.out(f"{name}: Tailscale is not installed.")
            return
        _require_success(result, name, "read the Tailscale version")
        if kind == "lima":
            result = _remote(
                target,
                options,
                "sudo -n /usr/local/sbin/tunnelholder-tailscale-update",
                ctx.env,
                timeout=UPDATER_TIMEOUT,
            )
            _require_success(result, name, "update Tailscale")
            output.out(f"{name}: {result.stdout.decode(errors='replace').strip()}")
            return
        version = result.stdout.decode(errors="replace").partition("\n")[0]
    output.out(f"{name}: Tailscale {version}.")


def delete(ctx: "Context") -> None:
    name = _holder_name(ctx)
    if not ctx.args.yes:
        if not sys.stdin.isatty():
            raise ConfigError(
                Problem(
                    "confirmation-required", "Use --yes to delete without a terminal."
                )
            )
        try:
            answer = input(f"Delete th-{name} and its pinned host key? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in {"y", "yes"}:
            raise ActionFailed(Problem("delete-declined", "Deletion declined."))
    lima.delete_instance(ctx.config, name, ctx.env)
