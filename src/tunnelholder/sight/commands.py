"""Command handlers for read-only reports."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..cli import Context


def status(ctx: Context) -> dict:
    from .. import output
    from ..errors import ActionFailed, Problem
    from .status import collect_status

    data, tailnets, observed = collect_status(ctx.config, ctx.env)
    if not ctx.json:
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
            output.out(f"Tunnel {name} on {holder}: {tunnel['state']}{detail}")
        for route in data["routes"]:
            output.out(f"Route {route['alias']}: {route['connection']}")
        for key in data["keys"]:
            state = "authorized" if key["authorized"] else "not authorized"
            output.out(f"Key {key['name']}: {state}")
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
