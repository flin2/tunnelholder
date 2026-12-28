"""Client commands for VPN and tailnet tunnels."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from .. import output
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import interface, lima
from ..ssh.render import render
from . import answer, handoff, tailscale
from .probes import result_of
from .status import (
    REPORT_TIMEOUT,
    ReportFailure,
    TailnetObservation,
    TunnelReport,
    VpnObservation,
    check_cancelled,
    observe_holders,
    observe_tunnels,
)

if TYPE_CHECKING:
    from ..cli import Context
    from ..config.model import Config, Tunnel
    from ..ssh.render import RenderedAlias


def _tunnel(ctx: Context, name: str) -> Tunnel:
    tunnel = ctx.config.tunnels.get(name)
    if tunnel is None:
        raise ConfigError(
            Problem("unknown-tunnel", f"No tunnel named {name!r} is configured.")
        )
    return tunnel


def _target(ctx: Context) -> tuple[str, str]:
    config, name = ctx.config, ctx.args.name
    kind = _tunnel(ctx, name).kind
    holder = ctx.args.on or config.default_holder
    _check_holder(config, holder)
    if kind == "tailscale":
        _check_tailnet_target(config, name, holder)
    return name, holder


def _check_holder(config: Config, holder: str | None) -> None:
    if holder not in config.holders:
        message = (
            "Choose a holder with --on."
            if holder is None
            else f"No holder named {holder!r} is configured."
        )
        raise ConfigError(Problem("unknown-holder", message))


def _check_tailnet_target(config: Config, name: str, holder: str) -> None:
    # A holder runs one Tailscale daemon, so another tailnet's command would act on it.
    for other in config.tunnels_expected_on(holder):
        if other != name and config.tunnels[other].kind == "tailscale":
            raise ConfigError(
                Problem(
                    "tailnet-conflict",
                    f"Holder {holder!r} is expected to carry tailnet {other!r}, "
                    f"not {name!r}.",
                    f"Choose the holder for {name!r} with --on.",
                )
            )


def up(ctx: Context) -> dict[str, str]:
    name, holder = _target(ctx)
    start = (
        tailscale.client_start
        if _tunnel(ctx, name).kind == "tailscale"
        else handoff.client_start
    )
    status = start(
        ctx.config,
        name,
        holder,
        replace=ctx.args.replace,
        no_input=ctx.args.no_input,
        env=ctx.env,
    )
    _check_action(status, "start", name, holder)
    return {"tunnel": name, "holder": holder}


def down(ctx: Context) -> dict[str, str]:
    name, holder = _target(ctx)
    kind = _tunnel(ctx, name).kind
    if kind == "tailscale" and ctx.config.holders[holder].kind != "lima":
        raise ConfigError(
            Problem(
                "tailnet-managed-by-user",
                f"Tailscale on {holder!r} is managed by the user.",
                "On the holder, run sudo tailscale down.",
            )
        )
    previous, _ = answer.helper_snapshot(holder, name, ctx.env)
    status = handoff.run_terminal_session(
        ctx.config,
        holder,
        "stop",
        name,
        kind=kind,
        no_input=ctx.args.no_input,
        env=ctx.env,
    )
    if status == 0 and previous is not None:
        answer.stop_helper(holder, name, ctx.env, expected=previous)
    if status == 127:
        raise ActionFailed(
            Problem(
                "holder-missing",
                f"TunnelHolder is missing on holder {holder!r}.",
                f"th holder provision {holder}",
            )
        )
    _check_action(status, "stop", name, holder)
    return {"tunnel": name, "holder": holder}


def _check_action(status: int, verb: str, name: str, holder: str) -> None:
    if status:
        raise ActionFailed(
            Problem(
                f"tunnel-{verb}",
                f"Could not {verb} {name!r} on {holder!r} (exit {status}).",
            )
        )


def _show(name: str, holder: str, observation: VpnObservation) -> None:
    health = observation.health()
    if health == "other mode":
        output.out(
            f"{name} on {holder}: running in {observation.entry['mode']} mode; "
            f"run th tunnel down {name} --on {holder}"
        )
        return
    if health in {"up", "degraded"}:
        device = observation.entry["record"]["interface"]
        suffix = (
            " (namespace)"
            if health == "up" and observation.entry["mode"] == "namespace"
            else ""
        )
        health += f" via {device}{suffix}"
        if observation.traffic() == "unconfirmed":
            health += ", traffic not confirmed"
    output.out(f"{name} on {holder}: {health}")
    for host, route in observation.routes["hosts"].items():
        label = (
            f"{host} ({route['address']})"
            if route["address"] != host and route["address"]
            else host
        )
        device = route["dev"]
        output.out(f"  {label}: {device if device else 'no route'}")
    _show_probes(observation.probes)
    if observation.dns is not None:
        result = "ok" if observation.dns == "answered" else "no response"
        output.out(f"  VPN DNS: {result}")


def _show_probes(probes: Sequence[dict]) -> None:
    for probe in probes:
        output.out(f"  TCP {probe['host']}:{probe['port']}: {result_of(probe)}")


def _show_tailnet(name: str, holder: str, observation: TailnetObservation) -> bool:
    backend = observation.backend
    if backend is None:
        output.out(f"{name} on {holder}: Tailscale status unavailable")
        return False
    parts = [backend["backend_state"], backend["device"]]
    if observation.health() == "degraded":
        parts.append("degraded")
    if observation.traffic() == "unconfirmed":
        parts.append("traffic not confirmed")
    output.out(f"{name} on {holder}: {', '.join(part for part in parts if part)}")
    for host, path in backend["paths"].items():
        output.out(f"  {host}: {path}")
    _show_probes(observation.probes)
    return True


def _tailnet_holders(
    config: Config, name: str, selected: str | None, target: str | None
) -> list[str]:
    expected = [
        holder
        for holder in config.holders
        if name in config.tunnels_expected_on(holder)
    ]
    if target is None:
        if expected or config.default_holder is None:
            return expected or list(config.holders)
        target = config.default_holder
    if selected is not None:
        _check_tailnet_target(config, name, target)
        return [target]
    has_tailnet = any(
        config.tunnels[item].kind == "tailscale"
        for item in config.tunnels_expected_on(target)
    )
    return [target] if target in expected or (not expected and not has_tailnet) else []


def _holder_version(
    ctx: Context, holder: str, aliases: Sequence[RenderedAlias]
) -> Problem | None:
    try:
        interface.check_hello(
            ctx.config,
            holder,
            env=ctx.env,
            read_only=True,
            batch=True,
            timeout=REPORT_TIMEOUT,
            aliases=aliases,
        )
    except interface.HolderVersionMismatch as error:
        return error.problems[0]
    except ActionFailed:
        pass
    return None


def status(ctx: Context) -> None:
    config, selected = ctx.config, ctx.args.name
    target = getattr(ctx.args, "on", None)
    if selected is not None:
        _tunnel(ctx, selected)
    if target is not None:
        _check_holder(config, target)
    holders = [target] if target is not None else list(config.holders)
    tunnels = {
        name: tunnel
        for name, tunnel in config.tunnels.items()
        if selected is None or selected == name
    }
    if not tunnels or not holders:
        output.out("No configured VPN tunnels on holders.")
        return

    vpns = {
        name: tunnel for name, tunnel in tunnels.items() if tunnel.kind != "tailscale"
    }
    tailnets = {
        name: _tailnet_holders(config, name, selected, target)
        for name, tunnel in tunnels.items()
        if tunnel.kind == "tailscale"
    }
    tailnets_on = {
        holder: [name for name, targets in tailnets.items() if holder in targets]
        for holder in holders
    }
    participating = [holder for holder in holders if vpns or tailnets_on[holder]]
    if not participating:
        output.out("No configured VPN tunnels on holders.")
        return
    aliases = render(config, ctx.env)

    def query(holder, cancelled):
        if config.holders[holder].kind == "lima":
            try:
                state = lima.report_state(holder, ctx.env)
            except ActionFailed as error:
                failure = ReportFailure(problem=error.problems[0])
                return holder, TunnelReport(failure=failure), None, None
            if state != "running":
                return holder, TunnelReport(), state, None
        report = observe_tunnels(
            config,
            holder,
            vpns,
            tailnets_on[holder],
            ctx.env,
            aliases,
            cancelled=cancelled,
        )
        version = None
        failure = report.failure
        if failure is not None and failure.status and not failure.stop_queries:
            check_cancelled(cancelled)
            version = _holder_version(ctx, holder, aliases)
        return holder, report, None, version

    observed = False
    results = {}
    for holder, report, state, version in observe_holders(participating, query):
        failure = report.failure
        if (
            failure is not None
            and failure.status == 255
            and config.holders[holder].kind != "local"
        ):
            state = "unreachable"
        results[holder] = report, state
        if state is not None:
            if vpns:
                output.out(f"{holder}: {state}")
                observed = True
        elif version is not None:
            output.warn(version.message)
            output.note(version.fix)
        elif failure is not None:
            if failure.problem is not None:
                message = failure.problem.message
                output.warn(f"{holder}: {message}" if vpns else message)
                if failure.problem.code == "lima-state" and failure.problem.fix:
                    output.note(failure.problem.fix)
            elif vpns:
                output.warn(
                    f"{holder}: could not read tunnel status (exit {failure.status})."
                )
            else:
                output.warn(
                    f"Could not read Tailscale status on {holder!r} "
                    f"(exit {failure.status})."
                )
        else:
            if error := report.network_failure:
                detail = (
                    error.problem.message if error.problem else f"exit {error.status}"
                )
                output.warn(
                    f"{holder}: could not read tunnel network status ({detail})."
                )
            for name, observation in report.vpns.items():
                _show(name, holder, observation)
                if helper := observation.password_helper(
                    holder, name, vpns[name].kind, ctx.env
                ):
                    output.out(f"  password helper: {helper}")
                observed = True

    for name, targets in tailnets.items():
        for holder in targets:
            report, state = results[holder]
            if state is not None:
                output.out(f"{name} on {holder}: {state}")
                observed = True
            elif name in report.tailnets:
                observed |= _show_tailnet(name, holder, report.tailnets[name])
    if not observed:
        raise ActionFailed(Problem("tunnel-status", "Could not observe tunnel status."))
