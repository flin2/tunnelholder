"""Read holder, tunnel, shared-connection and key state."""

import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from threading import Event

from ..config.model import Config
from ..errors import ActionFailed, Problem
from ..holder import interface, lima
from ..ssh.keys import key_state
from ..ssh.masters import master_state
from ..ssh.render import RenderedAlias, render
from ..tunnel.probes import result_of
from ..tunnel.status import (
    REPORT_TIMEOUT,
    TailnetObservation,
    TunnelReport,
    VpnObservation,
    check_cancelled,
    observe_holders,
    observe_tunnels,
)


@dataclass(frozen=True)
class HolderState:
    state: str
    version: str | None = None
    interface: int | None = None
    observed: bool = True
    problem: Problem | None = None
    system: dict | None = None
    python: str | None = None


def holder_state(
    config: Config,
    env: Mapping[str, str],
    name: str,
    *,
    aliases: Sequence[RenderedAlias] | None = None,
    cancelled: Event | None = None,
) -> HolderState:
    """Inspect a holder before sending a report request."""
    kind = config.holders[name].kind
    if kind == "lima":
        try:
            state = lima.report_state(name, env)
        except ActionFailed as error:
            return HolderState("unreachable", observed=False, problem=error.problems[0])
        if state != "running":
            return HolderState(state)

    check_cancelled(cancelled)
    try:
        code, reply = interface.run_session(
            config,
            name,
            "hello",
            read_only=True,
            batch=True,
            timeout=REPORT_TIMEOUT,
            aliases=aliases,
            env=env,
        )
    except interface.HolderVersionMismatch as error:
        return HolderState(
            "mismatch", error.version, error.interface, problem=error.problems[0]
        )
    except ActionFailed as error:
        observed = kind == "lima" or error.problems[0].code == "timeout"
        return HolderState("unreachable", observed=observed, problem=error.problems[0])
    if code == 127:
        return HolderState(
            "unreachable",
            problem=Problem(
                "holder-missing",
                f"TunnelHolder is missing on holder {name!r}.",
                f"th holder provision {name}",
            ),
        )
    if code or reply is None:
        return HolderState("unreachable")
    version = reply.get("version")
    system = reply.get("system")
    python = reply.get("python")
    return HolderState(
        "running",
        version if isinstance(version, str) else None,
        reply["interface"],
        system=system if isinstance(system, dict) else None,
        python=python if isinstance(python, str) else None,
    )


def holder_unreachable(config: Config, name: str) -> Problem:
    spec = config.holders[name]
    fix = (
        f"th holder provision {name}"
        if spec.kind == "local"
        else shlex.join(["ssh", "--", spec.ssh or name, "true"])
    )
    return Problem("holder-unreachable", f"Cannot ask holder {name!r}.", fix)


def holder_problem(config: Config, name: str, state: HolderState) -> Problem | None:
    """Say why a holder cannot be asked, and what to do, for check and doctor."""
    if state.state == "running":
        return None
    if state.state == "missing":
        return Problem(
            "holder-missing",
            f"Lima holder {name!r} is missing.",
            f"th holder create {name}",
        )
    if state.state == "stopped":
        return Problem(
            "holder-stopped",
            f"Lima holder {name!r} is stopped.",
            f"th holder start {name}",
        )
    if state.problem is not None:
        if state.problem.code in {"holder-version", "holder-missing"}:
            return state.problem
        if state.problem.code == "lima-state":
            return Problem(
                "holder-unreachable", state.problem.message, state.problem.fix
            )
        if state.problem.code == "holder-ssh-alias":
            return Problem(
                "holder-unreachable", state.problem.message, "th ssh install"
            )
    return holder_unreachable(config, name)


def _vpn_fields(observation: VpnObservation) -> dict:
    health = observation.health()
    state = (
        "degraded"
        if health in {"mismatch", "orphaned interface", "other mode"}
        else health
    )
    # The record outlives its process, so its interface and start time are
    # reported only while the tunnel is up or degraded.
    if observation.entry is None or state not in {"up", "degraded"}:
        return {"state": state}
    record = observation.entry["record"]
    return {
        "state": state,
        "traffic": observation.traffic(),
        "interface": record["interface"],
        "since": record["started"],
    }


def _tailnet_path(paths: Mapping[str, str]) -> tuple[str, str | None]:
    kinds, regions = set(), set()
    for path in paths.values():
        if path.startswith("relay (") and path.endswith(")"):
            kinds.add("relay")
            regions.add(path[7:-1])
        elif path in {"direct", "peer relay", "relay"}:
            kinds.add(path)
        else:
            kinds.add("unknown")
    if len(kinds) != 1:
        return "unknown", None
    return kinds.pop(), regions.pop() if len(regions) == 1 else None


def _tailnet_fields(observation: TailnetObservation) -> dict:
    backend = observation.backend
    if backend is None:
        return {"state": "unknown", "path": "unknown"}
    path, region = _tailnet_path(backend["paths"])
    return {
        "state": observation.health(),
        "traffic": observation.traffic(),
        "path": path,
        "region": region,
    }


def _destination_rows(
    config: Config, holder: str, tunnel: str, probes: Sequence[Mapping]
) -> list[dict]:
    """Pair each destination on this tunnel and holder with its probe, if any."""
    results = {(probe["host"], probe["port"]): result_of(probe) for probe in probes}
    return [
        {
            "name": name,
            "host": spec.host,
            "port": spec.port,
            "optional": spec.optional,
            "result": results.get((spec.host, spec.port)),
        }
        for name, spec in config.destinations.items()
        if spec.tunnel == tunnel and holder in spec.routes
    ]


def _tunnel_rows(
    config: Config,
    env: Mapping[str, str],
    holder: str,
    expected: set[str],
    tracked: set[str],
    report: TunnelReport,
) -> tuple[list[dict], dict[tuple[str, str], dict]]:
    rows, backends = [], {}
    for name, spec in config.tunnels.items():
        vpn = report.vpns.get(name)
        if name not in tracked and (vpn is None or vpn.entry is None):
            continue
        tailnet = report.tailnets.get(name)
        row = {
            "name": name,
            "kind": spec.kind,
            "holder": holder,
            "state": "unknown",
            "expected": name in expected,
            "traffic": None,
            "interface": None,
            "since": None,
            "path": "unknown" if spec.kind == "tailscale" else None,
            "region": None,
            "destinations": _destination_rows(
                config, holder, name, getattr(tailnet or vpn, "probes", ())
            ),
        }
        if tailnet is not None:
            row.update(_tailnet_fields(tailnet))
            if tailnet.backend is not None:
                backends[name, holder] = tailnet.backend
        elif vpn is not None:
            row.update(_vpn_fields(vpn))
            if helper := vpn.password_helper(holder, name, spec.kind, env):
                row["password_helper"] = helper
        rows.append(row)
    return rows, backends


def collect_status(
    config: Config,
    env: Mapping[str, str],
    *,
    holder_states: dict[str, HolderState] | None = None,
) -> tuple[dict, dict[tuple[str, str], dict], bool]:
    """Return the public report, tailnet details for display, and observation status."""
    data: dict[str, list[dict]] = {
        "holders": [],
        "tunnels": [],
        "routes": [],
        "keys": [],
    }
    observed = False
    backends = {}
    aliases = render(config, env)
    vpns = {
        name: spec for name, spec in config.tunnels.items() if spec.kind != "tailscale"
    }
    expected = {name: set(config.tunnels_expected_on(name)) for name in config.holders}
    unassigned = config.tunnels.keys() - set().union(*expected.values())

    def query(name, cancelled):
        state = holder_state(config, env, name, aliases=aliases, cancelled=cancelled)
        report = TunnelReport()
        # An unassigned tunnel can still be started on the default holder.
        # VPN records also identify tunnels running elsewhere.
        tracked = expected[name]
        if config.default_holder is None or config.default_holder == name:
            tracked = tracked | unassigned
        if state.state == "running":
            # One Tailscale daemon serves the expected tailnet if one is configured.
            tailnets = [
                tunnel
                for tunnel, spec in config.tunnels.items()
                if spec.kind == "tailscale" and tunnel in expected[name]
            ]
            if not tailnets:
                tailnets = [
                    tunnel
                    for tunnel, spec in config.tunnels.items()
                    if spec.kind == "tailscale" and tunnel in tracked
                ]
            report = observe_tunnels(
                config, name, vpns, tailnets, env, aliases, cancelled=cancelled
            )
        return name, state, tracked, report

    for name, state, tracked, report in observe_holders(list(config.holders), query):
        if holder_states is not None:
            holder_states[name] = state
        observed |= state.observed
        data["holders"].append(
            {
                "name": name,
                "kind": config.holders[name].kind,
                "state": state.state,
                "version": state.version,
                "interface": state.interface,
            }
        )
        rows, details = _tunnel_rows(config, env, name, expected[name], tracked, report)
        data["tunnels"].extend(rows)
        backends.update(details)

    for alias in aliases:
        origin = alias.origin
        destination = (
            config.destinations.get(origin.name)
            if origin.kind == "destination"
            else None
        )
        pid = age = None
        try:
            connection = master_state(env, alias.name)
        except ActionFailed:
            pass
        else:
            observed = True
            pid, age = connection.pid, connection.age
        data["routes"].append(
            {
                "alias": alias.name,
                "destination": origin.name if destination is not None else None,
                "via": origin.route or "direct",
                "master": destination is not None and destination.master,
                "connection": "open" if pid is not None else "closed",
                "pid": pid,
                "age": age,
            }
        )

    for name in config.keys:
        key = key_state(config, env, name, partial=True)
        observed |= key.fingerprint is not None or key.agent is not None
        data["keys"].append(
            {
                "name": name,
                "fingerprint": key.fingerprint,
                "agent": key.agent,
                "authorized": key.loaded,
            }
        )
    return data, backends, observed
