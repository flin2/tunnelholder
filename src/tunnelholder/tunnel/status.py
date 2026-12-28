"""Collect read-only tunnel observations for the status commands."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass, field
from threading import Event
from typing import TYPE_CHECKING, TypeVar

from ..errors import ActionFailed, Problem
from ..holder import interface
from . import answer
from .probes import Dns, Traffic, traffic

if TYPE_CHECKING:
    from ..config.model import Config, Tunnel
    from ..ssh.render import RenderedAlias

REPORT_TIMEOUT = 20
# Interface 3 runs up to 32 ten-second TCP probes concurrently.
_PROBE_BATCH = 32

_Result = TypeVar("_Result")


def check_cancelled(cancelled: Event | None) -> None:
    if cancelled is not None and cancelled.is_set():
        raise CancelledError


def observe_holders(
    holders: Sequence[str], query: Callable[[str, Event], _Result]
) -> Iterator[_Result]:
    """Overlap independent holders and return observations in holder order."""
    cancelled = Event()

    def observe(holder):
        check_cancelled(cancelled)
        return query(holder, cancelled)

    if len(holders) < 2:
        yield from map(observe, holders)
        return
    with ThreadPoolExecutor(max_workers=min(len(holders), 8)) as pool:
        try:
            yield from pool.map(observe, holders)
        finally:
            # Stop new sessions before the pool waits for in-flight requests.
            cancelled.set()


@dataclass(frozen=True)
class VpnObservation:
    entry: dict | None
    routes: dict
    probes: list[dict]
    holder_mode: str
    context_available: bool
    network_available: bool
    dns: Dns | None = None

    def password_helper(self, holder, name, kind, env):
        if kind == "openvpn" and self.entry is not None:
            record = self.entry["record"]
            definition = record["definition"]
            if (
                definition.get("kind") == "openvpn"
                and definition.get("credentials") == "client"
            ):
                return (
                    answer.helper_state(holder, name, env, request=record["request"])
                    or "stopped"
                )
        return None

    def health(self) -> str:
        """Judge the tunnel itself. A silent destination does not degrade it.

        The holder reports silent VPN DNS only if a server answered when the tunnel
        started and no destination answers now.
        """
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
            self.network_available
            and self.entry["interface_present"]
            and (
                not namespace
                or (self.entry["helper"] == "running" and self.context_available)
            )
            and device not in self.routes["default"]
            and all(route["dev"] == device for route in self.routes["hosts"].values())
            and self.dns != "silent"
        )
        return "up" if healthy else "degraded"

    def traffic(self) -> Traffic | None:
        """Look for an answer that came through this tunnel's interface."""
        if self.health() not in {"up", "degraded"}:
            return None
        device = self.entry["record"]["interface"]
        hosts = self.routes["hosts"]
        return traffic(
            (
                probe
                for probe in self.probes
                if hosts.get(probe["host"], {}).get("dev") == device
            ),
            self.dns,
        )


@dataclass(frozen=True)
class TailnetObservation:
    backend: dict | None
    probes: list[dict]
    network_available: bool

    def health(self) -> str:
        if self.backend is None:
            return "unknown"
        if self.backend["backend_state"] != "Running":
            return "down"
        return "up" if self.network_available else "degraded"

    def traffic(self) -> Traffic | None:
        return traffic(self.probes)


@dataclass(frozen=True)
class ReportFailure:
    status: int | None = None
    problem: Problem | None = None
    provider_error: bool = False

    @property
    def stop_queries(self) -> bool:
        if self.status is not None and self.status < 0:
            # A signal terminated the session, as when Ctrl-C reaches SSH.
            return True
        return self.status in {127, 255} or (
            self.problem is not None and self.problem.code != "holder-reply"
        )

    def stop_network(self, local: bool) -> bool:
        if local and self.problem is not None and self.problem.code == "timeout":
            return False
        return self.status == 2 or self.stop_queries


@dataclass(frozen=True)
class TunnelReport:
    vpns: dict[str, VpnObservation] = field(default_factory=dict)
    tailnets: dict[str, TailnetObservation] = field(default_factory=dict)
    failure: ReportFailure | None = None
    network_failure: ReportFailure | None = None


def _probes_for(
    network: dict | None, endpoints: Sequence[tuple[str, int]]
) -> tuple[list[dict], bool]:
    requested = set(endpoints)
    replies = {
        (probe["host"], probe["port"]): probe
        for probe in (network or {}).get("probes", ())
        if (probe["host"], probe["port"]) in requested
    }
    return list(replies.values()), replies.keys() == requested


def _merge_routes(routes, reported, hosts):
    """Keep every default device and reject missing or conflicting host routes."""
    routes["default"].extend(reported["default"])
    for host in hosts:
        previous = routes["hosts"].get(host)
        current = reported["hosts"].get(host)
        if current is None or (previous and previous["dev"] != current["dev"]):
            current = {"address": None, "dev": None}
        routes["hosts"][host] = current


def _unscoped_network(ask, system_vpns, tailnets, hosts, endpoints, local):
    """Batch system and tailnet probes, keeping each VPN route with its probe."""
    names = set(system_vpns).union(tailnets)
    probes = list(
        dict.fromkeys(
            pair for name in endpoints if name in names for pair in endpoints[name]
        )
    )
    if not probes and not system_vpns:
        return None, None, None
    vpn_probes = {pair for name in system_vpns for pair in endpoints[name]}
    tail_probes = {pair for name in tailnets for pair in endpoints[name]}
    vpn_hosts = dict.fromkeys(host for name in system_vpns for host in hosts[name])
    extras = vpn_hosts.keys() - {host for host, _ in vpn_probes}
    network = None
    tailnet = {"probes": []}
    network_failure = None
    routes_failed = False
    for start in range(0, max(len(probes), 1), _PROBE_BATCH):
        batch = probes[start : start + _PROBE_BATCH]
        needed = {pair[0] for pair in batch if pair in vpn_probes}
        if start == 0:
            needed.update(extras)
        routed = [host for host in vpn_hosts if host in needed]
        # A system VPN without destinations still needs the default route check.
        check_routes = bool(routed or (system_vpns and start == 0))
        if routes_failed:
            batch = [pair for pair in batch if pair in tail_probes]
            check_routes = False
        if not batch and not check_routes:
            continue
        reply, failure = ask(
            ["routes", "probes"] if check_routes else ["probes"],
            route_hosts=routed if check_routes else (),
            probes=batch,
        )
        if failure and failure.provider_error and check_routes:
            # A failed route provider discards the whole agent reply.
            routes_failed = True
            network_failure = failure
            independent = [pair for pair in batch if pair in tail_probes]
            if not independent:
                continue
            reply, failure = ask(["probes"], probes=independent)
        if failure is not None:
            network_failure = failure
            if failure.stop_network(local):
                break
            continue
        tailnet["probes"].extend(reply["probes"])
        if "routes" not in reply:
            continue
        if network is None:
            network = {"routes": {"hosts": {}, "default": []}, "probes": []}
        network["probes"].extend(reply["probes"])
        _merge_routes(network["routes"], reply["routes"], routed)
    return network, tailnet, network_failure


def observe_tunnels(
    config: Config,
    holder: str,
    vpns: Mapping[str, Tunnel],
    tailnets: Sequence[str],
    env: Mapping[str, str],
    aliases: Sequence[RenderedAlias],
    *,
    cancelled: Event | None = None,
) -> TunnelReport:
    """Read the tunnel state first, then check the network for running tunnels."""
    if not vpns and not tailnets:
        return TunnelReport()

    endpoints = {
        name: [] for name in config.tunnels if name in vpns or name in tailnets
    }
    for destination in config.destinations.values():
        if destination.tunnel in endpoints and holder in destination.routes:
            endpoints[destination.tunnel].append((destination.host, destination.port))
    hosts = {
        name: list(
            dict.fromkeys(
                [*(host for host, _ in endpoints[name]), *(tunnel.extra_hosts or ())]
            )
        )
        for name, tunnel in config.tunnels.items()
        if name in endpoints
    }

    def ask(sections, *, tunnels=(), context=None, route_hosts=(), probes=()):
        check_cancelled(cancelled)
        try:
            code, report = interface.run_session(
                config,
                holder,
                "report",
                payload={
                    "interface": interface.INTERFACE_VERSION,
                    "sections": sections,
                    "context": context,
                    "tunnels": list(tunnels),
                    "hosts": list(dict.fromkeys(route_hosts)),
                    "probes": list(dict.fromkeys(probes)),
                },
                read_only=True,
                batch=True,
                timeout=REPORT_TIMEOUT,
                aliases=aliases,
                env=env,
            )
        except ActionFailed as error:
            return None, ReportFailure(problem=error.problems[0])
        if code or report is None:
            # Interface 3 emits an empty object on provider failure (exit 1).
            return None, ReportFailure(
                status=code, provider_error=code == 1 and report == {}
            )
        return report, None

    mode = interface.holder_mode(config.holders[holder])
    sections = (["tunnels"] if vpns else []) + (["tailnet"] if tailnets else [])
    tail_hosts = [host for name in tailnets for host in hosts[name]]
    state, failure = ask(sections, tunnels=vpns, route_hosts=tail_hosts)
    vpn_failure = None
    if failure and failure.provider_error and vpns and tailnets:
        # The agent discards all sections when the VPN provider fails.
        vpn_failure = ReportFailure(
            problem=Problem("tunnel-status", "Could not read VPN status (exit 1).")
        )
        vpns = {}
        state, failure = ask(["tailnet"], route_hosts=tail_hosts)
    if failure is not None:
        return TunnelReport(failure=failure)

    entries = {entry["name"]: entry for entry in state.get("tunnels", ())}
    active = [
        name
        for name in vpns
        if name in entries
        and entries[name]["mode"] == mode
        and entries[name]["process"] == "running"
    ]
    tailnet = state.get("tailnet")
    active_tailnet = tailnet is not None and tailnet["backend_state"] == "Running"
    system_vpns = active if mode == "system" else []
    local = config.holders[holder].kind == "local"
    network, tail_network, network_failure = _unscoped_network(
        ask, system_vpns, tailnets if active_tailnet else (), hosts, endpoints, local
    )

    networks = dict.fromkeys(system_vpns, network)
    if mode == "namespace":
        for name in active:
            if network_failure is not None and network_failure.stop_network(local):
                break
            scoped, failure = ask(
                ["routes", "probes"],
                context=name,
                route_hosts=hosts[name],
                probes=endpoints[name],
            )
            networks[name] = scoped
            if failure is not None:
                network_failure = failure

    vpn_reports = {}
    for name in vpns:
        scoped = networks.get(name)
        routes = {"hosts": {}, "default": []}
        if scoped is not None:
            reported = scoped["routes"]
            routes = {
                "hosts": {
                    host: reported["hosts"].get(host, {"address": None, "dev": None})
                    for host in hosts[name]
                },
                "default": reported["default"],
            }
        probes, complete = _probes_for(scoped, endpoints[name])
        vpn_reports[name] = VpnObservation(
            entries.get(name),
            routes,
            probes,
            mode,
            (scoped or {}).get("context", {}).get("available", False),
            scoped is not None and complete,
            (scoped or {}).get("context", {}).get("dns"),
        )

    tailnet_reports = {}
    for name in tailnets:
        backend = tailnet
        if backend is not None:
            paths = backend["paths"]
            backend = {
                **backend,
                "paths": {
                    host: paths[host]
                    for host in hosts[name]
                    if active_tailnet and host in paths
                },
            }
        observed = tail_network if active_tailnet else None
        probes, complete = _probes_for(observed, endpoints[name])
        tailnet_reports[name] = TailnetObservation(backend, probes, complete)
    return TunnelReport(vpn_reports, tailnet_reports, vpn_failure, network_failure)
