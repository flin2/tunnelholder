"""Command handlers for read-only reports."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ..cli import Context
    from ..config import Config
    from .status import HolderState


def _tunnel_action(config: Config, tunnel: dict, tailnet: dict | None) -> str | None:
    from ..errors import ConfigError
    from ..holder.interface import build_definition

    name, holder, state = tunnel["name"], tunnel["holder"], tunnel["state"]
    silent = any(
        row["result"] == "no response" and not row["optional"]
        for row in tunnel["destinations"]
    )
    if state == "degraded" or (tunnel["traffic"] == "unconfirmed" and silent):
        return f"th tunnel status {name} --on {holder}"
    if state != "down":
        return None

    try:
        definition = build_definition(config, name, holder)
    except (ConfigError, OSError):
        # An unassigned VPN can be down on a holder where it has no hosts to route.
        return None
    if tunnel["kind"] == "tailscale":
        if tailnet is None:
            return None
        if tailnet["backend_state"] == "NeedsMachineAuth":
            device = tailnet["device"] or definition["device"]
            return (
                f"Approve device {device!r} on holder {holder!r} "
                "in the tailnet admin console."
            )
        if config.holders[holder].kind != "lima":
            from ..tunnel.tailscale import manual_up_command

            command = manual_up_command(definition["device"])
            return f"On holder {holder!r}, run {command}"
    return f"th tunnel up {name} --on {holder}"


def _status_actions(
    config: Config,
    data: dict,
    tailnets: dict[tuple[str, str], dict],
    holder_states: dict[str, HolderState],
) -> Iterator[str]:
    from .status import holder_problem

    for name, state in holder_states.items():
        problem = holder_problem(config, name, state)
        if problem is not None and problem.fix:
            yield problem.fix
    for tunnel in data["tunnels"]:
        holder = holder_states.get(tunnel["holder"])
        if holder is not None and holder.state == "running":
            tailnet = tailnets.get((tunnel["name"], tunnel["holder"]))
            if action := _tunnel_action(config, tunnel, tailnet):
                yield action
    masters = [
        route["alias"]
        for route in data["routes"]
        if route["master"] and route["connection"] == "closed"
    ]
    if masters:
        yield f"th master up {' '.join(masters)}"
    for key in data["keys"]:
        if not key["authorized"]:
            yield f"th key unlock {key['name']}"


def status(ctx: Context) -> dict:
    from .. import output
    from ..errors import ActionFailed, Problem
    from .status import collect_status

    holder_states: dict[str, HolderState] | None = None if ctx.json else {}
    data, tailnets, observed = collect_status(
        ctx.config, ctx.env, holder_states=holder_states
    )
    if holder_states is not None:
        for holder in data["holders"]:
            output.out(f"Holder {holder['name']}: {holder['state']}")
        for tunnel in data["tunnels"]:
            name, holder = tunnel["name"], tunnel["holder"]
            detail = ""
            if tailnet := tailnets.get((name, holder)):
                parts = [tailnet["backend_state"]]
                if tailnet["device"]:
                    parts.append(f"device {tailnet['device']}")
                detail = f" ({', '.join(parts)})"
            if tunnel["interface"]:
                detail += f" via {tunnel['interface']}"
            if (
                tunnel["kind"] == "openvpn"
                and tunnel["state"] == "up"
                and ctx.config.holders[holder].vpn_mode == "namespace"
            ):
                detail += " (namespace)"
            if tunnel["traffic"] == "unconfirmed":
                detail += ", traffic not confirmed"
            output.out(f"Tunnel {name} on {holder}: {tunnel['state']}{detail}")
            for row in tunnel["destinations"]:
                if row["result"] not in {None, "ok"}:
                    output.out(
                        f"  Destination {row['name']} ({row['host']}:{row['port']}): "
                        f"{row['result']}"
                    )
        for route in data["routes"]:
            output.out(f"Route {route['alias']}: {route['connection']}")
        for key in data["keys"]:
            state = "authorized" if key["authorized"] else "not authorized"
            output.out(f"Key {key['name']}: {state}")
        actions = dict.fromkeys(
            _status_actions(ctx.config, data, tailnets, holder_states)
        )
        if actions:
            output.out("\nSuggested actions")
            for action in actions:
                output.out(f"  {action}")
    if not observed:
        raise ActionFailed(
            Problem(
                "status-unavailable",
                "Could not observe any status.",
                "Run th doctor to check the client configuration and programs.",
            ),
            data=data,
        )
    return data


def check(ctx: Context) -> dict:
    from .. import output
    from ..errors import Unhealthy
    from . import check as health

    data, problems = health.inspect(
        ctx.config, ctx.env, ctx.args.name, no_login=ctx.args.no_login
    )
    if not ctx.json:
        for row in data["checks"]:
            output.out(
                f"{row['group']} {row['subject']}: {row['result']} ({row['detail']})"
            )
    if problems:
        raise Unhealthy(problems, data=data)
    return data


def doctor(ctx: Context) -> dict:
    from ..errors import Unhealthy
    from . import doctor as diagnostics

    data, problems = diagnostics.inspect(ctx.config, ctx.env)
    if not ctx.json:
        diagnostics.show(ctx.config, data)
    if problems:
        raise Unhealthy(problems, data=data)
    return data
