"""Client commands for VPN and tailnet tunnels."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .. import output
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import interface
from . import handoff, tailscale

if TYPE_CHECKING:
    from ..cli import Context
    from ..config.model import Config, Tunnel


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
    if holder not in config.holders:
        message = (
            "Choose a holder with --on."
            if holder is None
            else f"No holder named {holder!r} is configured."
        )
        raise ConfigError(Problem("unknown-holder", message))
    # A holder runs one Tailscale daemon, so another tailnet's command would act on it.
    for other in config.tunnels_expected_on(holder) if kind == "tailscale" else ():
        if other != name and config.tunnels[other].kind == "tailscale":
            raise ConfigError(
                Problem(
                    "tailnet-conflict",
                    f"Holder {holder!r} is expected to carry tailnet {other!r}, "
                    f"not {name!r}.",
                    f"Choose the holder for {name!r} with --on.",
                )
            )
    return name, holder


def up(ctx: Context) -> None:
    name, holder = _target(ctx)
    start = (
        tailscale.client_start
        if _tunnel(ctx, name).kind == "tailscale"
        else handoff.client_start
    )
    status = start(ctx.config, name, holder, replace=ctx.args.replace, env=ctx.env)
    _check_action(status, "start", name, holder)


def down(ctx: Context) -> None:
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
    status = handoff.run_terminal_session(
        ctx.config, holder, "stop", name, kind=kind, env=ctx.env
    )
    if status == 127:
        raise ActionFailed(
            Problem(
                "holder-missing",
                f"TunnelHolder is missing on holder {holder!r}.",
                f"th holder provision {holder}",
            )
        )
    _check_action(status, "stop", name, holder)


def _check_action(status: int, verb: str, name: str, holder: str) -> None:
    if status:
        raise ActionFailed(
            Problem(
                f"tunnel-{verb}",
                f"Could not {verb} {name!r} on {holder!r} (exit {status}).",
            )
        )


@dataclass(frozen=True)
class VpnObservation:
    entry: dict | None
    routes: dict
    probes: list[dict]
    holder_mode: str
    context_available: bool = False

    def health(self) -> str:
        if self.entry is None:
            return "down"
        process, mode = self.entry["process"], self.entry["mode"]
        if mode != self.holder_mode:
            return "other mode" if process == "running" else "down"
        if process == "mismatch":
            return "mismatch"
        namespace = mode == "namespace"
        if process != "running":
            if not namespace and self.entry["interface_present"]:
                return "orphaned interface"
            return "down"
        device = self.entry["record"]["interface"]
        healthy = (
            self.entry["interface_present"]
            and (
                not namespace
                or (self.entry["helper"] == "running" and self.context_available)
            )
            and device not in self.routes["default"]
            and all(route["dev"] == device for route in self.routes["hosts"].values())
            and all(probe["ok"] for probe in self.probes)
        )
        return "up" if healthy else "degraded"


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
    output.out(f"{name} on {holder}: {health}")
    for host, route in observation.routes["hosts"].items():
        label = (
            f"{host} ({route['address']})"
            if route["address"] != host and route["address"]
            else host
        )
        device = route["dev"]
        output.out(f"  {label}: {device if device else 'no route'}")
    for probe in observation.probes:
        result = "ok" if probe["ok"] else "no response"
        output.out(f"  TCP {probe['host']}:{probe['port']}: {result}")


def observe_vpns(
    config: Config,
    holder: str,
    tunnels: Mapping[str, Tunnel],
    env: Mapping[str, str],
    *,
    batch: bool = False,
    timeout: float = 180,
) -> tuple[int, dict[str, VpnObservation] | None]:
    """Read VPN records, routes and probes, grouped by tunnel on one holder."""
    probes = {name: [] for name in tunnels}
    for dest in config.destinations.values():
        if dest.tunnel in probes and holder in dest.routes:
            probes[dest.tunnel].append((dest.host, dest.port))
    hosts = {
        name: tuple(
            dict.fromkeys(
                [*(host for host, _ in probes[name]), *(tunnel.extra_hosts or ())]
            )
        )
        for name, tunnel in tunnels.items()
    }

    def ask(sections, *, context=None, route_hosts=(), endpoints=()):
        return interface.run_session(
            config,
            holder,
            "report",
            payload={
                "interface": interface.INTERFACE_VERSION,
                "sections": sections,
                "context": context,
                "tunnels": list(tunnels) if context is None else [],
                "hosts": list(dict.fromkeys(route_hosts)),
                "probes": list(dict.fromkeys(endpoints)),
            },
            read_only=True,
            batch=batch,
            timeout=timeout,
            env=env,
        )

    spec = config.holders[holder]
    mode = interface.holder_mode(spec)
    if mode == "namespace":
        code, report = ask(["tunnels"])
    else:
        code, report = ask(
            ["tunnels", "routes", "probes"],
            route_hosts=(host for items in hosts.values() for host in items),
            endpoints=(probe for items in probes.values() for probe in items),
        )
    selected = list(tunnels)
    if code or report is None:
        if not (code and code != 255 and mode == "system" and spec.kind != "lima"):
            return code, None
        # The routes section can fail on a holder without the system-mode tools.
        try:
            fallback_code, fallback = ask(["tunnels"])
        except ActionFailed:
            return code, None
        if fallback_code or fallback is None:
            return code, None
        entries = {
            item["name"]: item
            for item in fallback["tunnels"]
            if item["mode"] == "namespace" and item["process"] == "running"
        }
        if not entries:
            return code, None
        selected = [name for name in selected if name in entries]
        report = {}
    else:
        entries = {item["name"]: item for item in report["tunnels"]}

    observations = {}
    for name in selected:
        entry = entries.get(name)
        network = report
        if mode == "namespace":
            network = {}
            if entry and entry["mode"] == "namespace" and entry["process"] == "running":
                status, scoped = ask(
                    ["routes", "probes"],
                    context=name,
                    route_hosts=hosts[name],
                    endpoints=probes[name],
                )
                if not status and scoped is not None:
                    network = scoped
                elif status:
                    code = status if not code or code == 255 else code
        elif entry and entry["mode"] != mode:
            network = {}
        routes = network.get("routes", {"hosts": {}, "default": []})
        observations[name] = VpnObservation(
            entry,
            {
                "hosts": {
                    host: routes["hosts"].get(host, {"address": None, "dev": None})
                    for host in hosts[name]
                },
                "default": routes["default"],
            },
            [
                probe
                for probe in network.get("probes", [])
                if (probe["host"], probe["port"]) in probes[name]
            ],
            mode,
            network.get("context", {}).get("available", False),
        )
    return code, observations


def _warn_holder_version(ctx: Context, holder: str) -> bool:
    try:
        interface.check_hello(ctx.config, holder, env=ctx.env, read_only=True)
    except interface.HolderVersionMismatch as error:
        problem = error.problems[0]
        output.warn(problem.message)
        output.note(problem.fix)
        return True
    except ActionFailed:
        pass
    return False


def _vpn_status(ctx: Context, tunnels: dict[str, Tunnel]) -> bool:
    config = ctx.config
    observed = False
    for holder in config.holders:
        try:
            code, report = observe_vpns(config, holder, tunnels, ctx.env)
        except ActionFailed as error:
            output.warn(f"{holder}: {error}")
            continue
        if code and code != 255 and _warn_holder_version(ctx, holder):
            continue
        if report is not None:
            observed = True
            for name, observation in report.items():
                _show(name, holder, observation)
        elif code == 255 and config.holders[holder].kind != "local":
            output.out(f"{holder}: unreachable")
            observed = True
        else:
            output.warn(f"{holder}: could not read tunnel status (exit {code}).")
    return observed


def _tailnet_status(ctx: Context, tunnels: list[str]) -> bool:
    config = ctx.config
    observed = False
    for name in tunnels:
        holders = [
            holder
            for holder in config.holders
            if name in config.tunnels_expected_on(holder)
        ]
        if not holders:
            holders = (
                [config.default_holder]
                if config.default_holder
                else list(config.holders)
            )
        for holder in holders:
            try:
                report = tailscale.observe(config, name, holder, ctx.env)
            except ActionFailed as error:
                # An unreachable holder is an observation (OP-14), as for VPN kinds.
                if error.problems[0].code == "holder-unreachable":
                    output.out(f"{name} on {holder}: unreachable")
                    observed = True
                elif not _warn_holder_version(ctx, holder):
                    output.warn(str(error))
                continue
            tailnet = report["tailnet"]
            if tailnet is None:
                output.out(f"{name} on {holder}: Tailscale status unavailable")
                continue
            observed = True
            parts = [tailnet["backend_state"], tailnet["device"]]
            if tailnet["backend_state"] == "Running" and any(
                not probe["ok"] for probe in report["probes"]
            ):
                parts.append("degraded")
            output.out(
                f"{name} on {holder}: {', '.join(part for part in parts if part)}"
            )
            for host, path in tailnet["paths"].items():
                output.out(f"  {host}: {path}")
            for probe in report["probes"]:
                result = "ok" if probe["ok"] else "no response"
                output.out(f"  TCP {probe['host']}:{probe['port']}: {result}")
    return observed


def status(ctx: Context) -> None:
    config, selected = ctx.config, ctx.args.name
    if selected:
        _tunnel(ctx, selected)
    tunnels = {
        name: tunnel
        for name, tunnel in config.tunnels.items()
        if selected is None or selected == name
    }
    if not tunnels or not config.holders:
        output.out("No configured OpenConnect tunnels on holders.")
        return
    vpn = {
        name: tunnel for name, tunnel in tunnels.items() if tunnel.kind != "tailscale"
    }
    tailnet = [name for name, tunnel in tunnels.items() if tunnel.kind == "tailscale"]
    vpn_observed = bool(vpn) and _vpn_status(ctx, vpn)
    tailnet_observed = bool(tailnet) and _tailnet_status(ctx, tailnet)
    if not (vpn_observed or tailnet_observed):
        raise ActionFailed(Problem("tunnel-status", "Could not observe tunnel status."))
