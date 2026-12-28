"""Assert the health of selected routes in dependency order."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache, partial
from itertools import chain

from .. import run
from ..config.model import Config, Destination
from ..errors import ActionFailed, ConfigError, Problem
from ..holder import interface
from ..ssh.check import _effective_options
from ..ssh.keys import key_state
from ..ssh.masters import master_state
from ..ssh.render import RenderedAlias, render
from ..tunnel.probes import result_of
from .status import holder_problem, holder_state, holder_unreachable

_REPORT_TIMEOUT = 20
_Env = Mapping[str, str]


@dataclass(frozen=True)
class _Note:
    """A row that neither passes nor fails the check."""

    result: str
    detail: str


_Assertion = Callable[[], str | Problem | _Note]


@dataclass(frozen=True)
class _Route:
    alias: str
    holder: str | None
    destination: Destination

    @property
    def endpoint(self) -> tuple[str, int]:
        return self.destination.host, self.destination.port


def _select(
    config: Config, env: _Env, names: Sequence[str]
) -> tuple[list[RenderedAlias], list[str], list[_Route], list[str]]:
    rendered = {alias.name: alias for alias in render(config, env)}
    selected = set(names)
    unknown = selected.difference(
        rendered, config.holders, config.destinations, config.tunnels
    )
    if unknown:
        raise ConfigError(
            [
                Problem(
                    "unknown-name",
                    f"No destination, alias, tunnel or holder named {name!r}.",
                    "Choose a name from th config show or th ssh show.",
                )
                for name in sorted(unknown)
            ],
            data={"checks": []},
        )

    holders = {name for name in config.holders if not selected or name in selected}
    aliases = set()
    routes = []
    for alias in rendered.values():
        origin = alias.origin
        if origin.kind != "destination":
            continue
        destination = config.destinations[origin.name]
        holder = origin.route if origin.route in config.holders else None
        # A destination's name is its direct route's alias, which selects that
        # route only; without a direct route, the name selects every route.
        matches = {alias.name, holder, destination.tunnel}
        if "direct" not in destination.routes:
            matches.add(origin.name)
        if selected and selected.isdisjoint(matches):
            continue
        routes.append(_Route(alias.name, holder, destination))
        aliases.add(alias.name)
        if holder is not None:
            holders.add(holder)

    # A named tunnel expected on no holder is checked where th tunnel up starts it.
    unrouted = [
        name
        for name in config.tunnels
        if name in selected
        and not any(name in config.tunnels_expected_on(h) for h in config.holders)
    ]
    if unrouted:
        if config.default_holder is None:
            raise ConfigError(
                [
                    Problem(
                        "unknown-name",
                        f"Tunnel {name!r} is used by no destination through a "
                        "holder, and no holder is configured to check it on.",
                        "Add a holder to the configuration.",
                    )
                    for name in unrouted
                ],
                data={"checks": []},
            )
        holders.add(config.default_holder)

    # Generated aliases may also be part of a holder's SSH path.
    for name in holders:
        spec = config.holders[name]
        target = name if spec.kind == "lima" else spec.ssh
        if target in rendered:
            aliases.add(target)
    pending = list(aliases)
    while pending:
        jump = dict(rendered[pending.pop()].options).get("ProxyJump")
        if jump in rendered and jump not in aliases:
            aliases.add(jump)
            pending.append(jump)

    return (
        [alias for name, alias in rendered.items() if name in aliases],
        [name for name in config.holders if name in holders],
        routes,
        unrouted,
    )


class _Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.problems: list[Problem] = []

    def group(
        self,
        name: str,
        assertions: Iterable[tuple[str, _Assertion]],
        *,
        skip: str = "",
    ) -> None:
        reason = "An earlier group failed." if self.problems else skip
        for subject, evaluate in assertions:
            if reason:
                result, detail = "skipped", reason
            else:
                observation = evaluate()
                if isinstance(observation, Problem):
                    self.problems.append(observation)
                    result, detail = "fail", observation.message
                elif isinstance(observation, _Note):
                    result, detail = observation.result, observation.detail
                else:
                    result, detail = "ok", observation
            self.rows.append(
                {"group": name, "subject": subject, "result": result, "detail": detail}
            )


def _alias(env: _Env, alias: RenderedAlias) -> str | Problem:
    argv, _ = run.ssh_command(["-G", "--", alias.name], env)
    effective = _effective_options(argv, env, alias.name)
    if isinstance(effective, Problem):
        return Problem("alias-mismatch", effective.message, "th ssh check")

    expected = dict(alias.options)
    host = expected["HostName"]
    jump = expected.get("ProxyJump")
    command = expected.get("ProxyCommand")
    actual_host = effective.get("hostname", [])
    actual_jump = effective.get("proxyjump", [])
    proxy = effective.get("proxycommand", [])
    if actual_jump == ["none"]:
        actual_jump = []
    if (
        [value.casefold() for value in actual_host] == [host.casefold()]
        and actual_jump == ([] if jump is None else [jump])
        and (proxy in ([], ["none"]) if command is None else proxy == [command])
    ):
        if command is not None:
            return "Host and proxy command match the rendered relay alias."
        return "Host and jump match the rendered alias."

    found_host = ", ".join(actual_host) or "none"
    found_jump = ", ".join(actual_jump or proxy) or "none"
    if command is not None:
        return Problem(
            "alias-mismatch",
            f"{alias.name}: expected host {host!r} and proxy command {command!r}. "
            f"The effective host is {found_host!r} and proxy is {found_jump!r}.",
            "th ssh check",
        )
    return Problem(
        "alias-mismatch",
        f"{alias.name}: expected host {host!r} and jump {jump or 'none'!r}. "
        f"The effective host is {found_host!r} and jump is {found_jump!r}.",
        "th ssh check",
    )


def _holder(config: Config, env: _Env, name: str) -> str | Problem:
    state = holder_state(config, env, name)
    if problem := holder_problem(config, name, state):
        return problem
    return f"Reachable with interface {state.interface}."


def _report(
    config: Config,
    env: _Env,
    holder: str,
    sections: list[str],
    *,
    context: str | None = None,
    tunnels: Iterable[str] = (),
    hosts: Iterable[str] = (),
    probes: Iterable[tuple[str, int]] = (),
    timeout: int = _REPORT_TIMEOUT,
) -> dict | Problem:
    try:
        code, reply = interface.run_session(
            config,
            holder,
            "report",
            payload={
                "interface": interface.INTERFACE_VERSION,
                "sections": sections,
                "context": context,
                "tunnels": list(tunnels),
                "hosts": list(dict.fromkeys(hosts)),
                "probes": list(dict.fromkeys(probes)),
            },
            read_only=True,
            batch=True,
            timeout=timeout,
            env=env,
        )
    except (ActionFailed, OSError):
        return holder_unreachable(config, holder)
    if code or reply is None:
        return holder_unreachable(config, holder)
    return reply


def _tunnel(
    name: str, holder: str, tailnet: bool, mode: str, report: dict | Problem
) -> str | Problem:
    if isinstance(report, Problem):
        return report
    fix = f"th tunnel up {name} --on {holder}"
    if tailnet:
        backend = (report["tailnet"] or {}).get("backend_state")
        if backend == "Running":
            return "Tailscale is running."
        return Problem(
            "tailnet-not-running",
            f"{name} on {holder}: Tailscale state is {backend or 'unavailable'}.",
            fix,
        )
    entry = _vpn_entry(report, name)
    if entry is not None and entry["process"] == "running":
        if entry["mode"] != mode:
            return Problem(
                "tunnel-other-mode",
                f"Tunnel {name!r} is running in {entry['mode']} mode on this holder.",
                f"th tunnel down {name} --on {holder}",
            )
        if entry["interface_present"] and (
            mode != "namespace" or entry["helper"] == "running"
        ):
            return f"Running on {entry['record']['interface']}."
    return _tunnel_down(name, holder)


def _tunnel_down(name: str, holder: str) -> Problem:
    fix = f"th tunnel up {name} --on {holder}"
    return Problem("tunnel-down", f"{name} on {holder} is down.", fix)


def _vpn_entry(report: dict, name: str) -> dict | None:
    return next((entry for entry in report["tunnels"] if entry["name"] == name), None)


def _restart_fix(name: str, holder: str, kind: str) -> str:
    up = f"th tunnel up {name} --on {holder}"
    if kind == "openvpn":
        return f"Run th tunnel down {name} --on {holder}, then {up}."
    return f"{up} --replace"


def _routing(
    route: _Route, record: dict, report: dict | Problem, *, kind: str
) -> str | Problem:
    host = route.destination.host
    fix = _restart_fix(route.destination.tunnel, route.holder, kind)
    carried = record["definition"].get("hosts")
    if not isinstance(carried, list) or not any(
        isinstance(item, str) and item.casefold() == host.casefold() for item in carried
    ):
        return Problem(
            "tunnel-not-carried",
            f"{route.alias}: {host} is absent from the running tunnel's host list.",
            fix,
        )
    if isinstance(report, Problem):
        return report
    device = record["interface"]
    actual = report["routes"]["hosts"].get(host, {}).get("dev")
    if actual != device:
        return Problem(
            "route-wrong-interface",
            f"{route.alias}: {host} routes via {actual or 'no interface'}. "
            f"Expected {device}.",
            fix,
        )
    return f"{host} routes via {device}."


def _default_route(
    name: str, holder: str, record: dict, report: dict | Problem, *, kind: str
) -> str | Problem:
    if isinstance(report, Problem):
        return report
    device = record["interface"]
    if device in report["routes"]["default"]:
        return Problem(
            "default-route-on-tunnel",
            f"The default route on {holder} uses {name}'s interface {device}.",
            _restart_fix(name, holder, kind),
        )
    return f"The default route stays off {device}."


def _probe(route: _Route, report: dict | Problem, *, kind: str) -> str | Problem:
    if isinstance(report, Problem):
        return report
    host, port = route.endpoint
    results = {
        result_of(item)
        for item in report["probes"]
        if (item["host"], item["port"]) == route.endpoint
    }
    if "ok" in results:
        return f"{host}:{port} answers."
    source = f"holder {route.holder}" if route.holder else "the client"
    outcome = "refused the connection" if "refused" in results else "did not answer"
    if report.get("context", {}).get("dns") == "silent":
        # The fault is the tunnel's, so an optional destination does not excuse it.
        return Problem(
            "tunnel-silent",
            f"{route.alias}: nothing answers through tunnel "
            f"{route.destination.tunnel!r} on {route.holder}, including the VPN's "
            "DNS servers, which answered when it started.",
            _restart_fix(route.destination.tunnel, route.holder, kind),
        )
    return Problem(
        "probe-failed",
        f"{route.alias}: {host}:{port} {outcome} from {source}.",
        f"Check that {host} accepts TCP connections on port {port} from {source}.",
    )


def _connection(env: _Env, alias: str) -> str | Problem:
    try:
        if master_state(env, alias).pid is not None:
            return "Shared connection is open."
    except (ActionFailed, OSError):
        pass
    return Problem(
        "connection-closed",
        f"{alias}: no open shared connection was found.",
        f"th master up {alias}",
    )


def _key(config: Config, env: _Env, name: str) -> str | Problem:
    try:
        if key_state(config, env, name, partial=True).loaded:
            return "Authorized in the selected agent."
    except OSError:
        pass
    return Problem("key-locked", f"Key {name!r} is locked.", f"th key unlock {name}")


def _login(env: _Env, route: _Route) -> str | Problem:
    argv, _ = run.ssh_command(
        [
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "ConnectTimeout=20",
            route.alias,
            "true",
        ],
        env,
    )
    try:
        # A server's banner reaches standard error unchanged, in any encoding.
        reply = run.run(argv, env=env, input=b"", check=False, timeout=25, text=False)
    except ActionFailed as error:
        detail = error.problems[0].message
    except OSError as error:
        detail = str(error)
    else:
        if reply.returncode == 0:
            return "Batch login succeeded."
        stderr = reply.stderr.decode("utf-8", errors="replace").strip()
        detail = stderr or f"SSH exited with code {reply.returncode}."

    key = route.destination.key
    message = f"{route.alias}: batch login failed. {detail}"
    if key is not None:
        message += (
            f" If {key} is unlocked, check its public key authorization on the server."
        )
    return Problem(
        "login-refused",
        message,
        f"th key unlock {key}"
        if key is not None
        else "Log in once by hand to see why.",
    )


def inspect(
    config: Config, env: _Env, names: Sequence[str], *, no_login: bool
) -> tuple[dict, list[Problem]]:
    aliases, holders, routes, unrouted = _select(config, env, names)
    tunnel_routes = {(route.holder, route.destination.tunnel) for route in routes}
    expected = {
        holder: [
            name
            for name in config.tunnels_expected_on(holder)
            if (holder, name) in tunnel_routes
        ]
        for holder in holders
    }
    if unrouted:
        expected[config.default_holder].extend(unrouted)
    vpn_routes = [
        route
        for route in routes
        if route.holder is not None
        and route.destination.tunnel is not None
        and config.tunnels[route.destination.tunnel].kind != "tailscale"
    ]
    keys = dict.fromkeys(
        route.destination.key for route in routes if route.destination.key is not None
    )
    modes = {
        holder: interface.holder_mode(config.holders[holder]) for holder in holders
    }
    vpn_contexts = set()
    system_hosts = {}
    for route in vpn_routes:
        if modes[route.holder] == "namespace":
            vpn_contexts.add((route.holder, route.destination.tunnel))
        else:
            system_hosts.setdefault(route.holder, []).append(route.destination.host)

    def context_for(route: _Route) -> str | None:
        tunnel = route.destination.tunnel
        return tunnel if (route.holder, tunnel) in vpn_contexts else None

    @cache
    def tunnel_report(holder: str) -> dict | Problem:
        tunnels = expected[holder]
        sections = []
        if any(config.tunnels[name].kind != "tailscale" for name in tunnels):
            sections.append("tunnels")
        if any(config.tunnels[name].kind == "tailscale" for name in tunnels):
            sections.append("tailnet")
        return _report(config, env, holder, sections, tunnels=tunnels)

    @cache
    def namespace_report(holder: str, tunnel: str) -> dict | Problem:
        selected = [
            route
            for route in vpn_routes
            if route.holder == holder and route.destination.tunnel == tunnel
        ]
        report = _report(
            config,
            env,
            holder,
            ["routes", "probes"],
            context=tunnel,
            hosts=(route.destination.host for route in selected),
            probes=(route.endpoint for route in selected),
        )
        if isinstance(report, dict) and not report["context"]["available"]:
            return _tunnel_down(tunnel, holder)
        return report

    @cache
    def route_report(holder: str, context: str | None) -> dict | Problem:
        if context is not None:
            return namespace_report(holder, context)
        return _report(
            config,
            env,
            holder,
            ["routes"],
            hosts=system_hosts.get(holder, ()),
        )

    @cache
    def probe_report(holder: str | None, context: str | None) -> dict | Problem:
        if context is not None:
            return namespace_report(holder, context)
        endpoints = dict.fromkeys(
            r.endpoint for r in routes if r.holder == holder and context_for(r) is None
        )
        if holder is None:
            return {"probes": interface.report_probes(list(endpoints), env)}
        # Only probe after the routing group passes. DNS may have changed by then.
        hosts = system_hosts.get(holder, ())
        if hosts:
            return _report(
                config,
                env,
                holder,
                ["routes", "probes"],
                hosts=hosts,
                probes=endpoints,
                timeout=40,
            )
        return _report(config, env, holder, ["probes"], probes=endpoints)

    def check_tunnel(name: str, holder: str) -> str | Problem:
        tailnet = config.tunnels[name].kind == "tailscale"
        return _tunnel(name, holder, tailnet, modes[holder], tunnel_report(holder))

    def check_route(route: _Route) -> str | Problem:
        name = route.destination.tunnel
        entry = _vpn_entry(tunnel_report(route.holder), name)
        return _routing(
            route,
            entry["record"],
            route_report(route.holder, context_for(route)),
            kind=config.tunnels[name].kind,
        )

    def check_default(name: str, holder: str) -> str | Problem:
        entry = _vpn_entry(tunnel_report(holder), name)
        context = name if modes[holder] == "namespace" else None
        return _default_route(
            name,
            holder,
            entry["record"],
            route_report(holder, context),
            kind=config.tunnels[name].kind,
        )

    def check_probe(route: _Route) -> str | Problem:
        holder, name = route.holder, route.destination.tunnel
        report = probe_report(holder, context_for(route))
        if holder in system_hosts and name and config.tunnels[name].kind != "tailscale":
            record = _vpn_entry(tunnel_report(holder), name)["record"]
            kind = config.tunnels[name].kind
            routing = _routing(route, record, report, kind=kind)
            if isinstance(routing, Problem):
                return routing
            default = _default_route(name, holder, record, report, kind=kind)
            if isinstance(default, Problem):
                return default
        kind = config.tunnels[name].kind if name else ""
        return _probe(route, report, kind=kind)

    unreachable = set()

    def of_destination(
        route: _Route, evaluate: Callable[[], str | Problem]
    ) -> str | Problem | _Note:
        """Let an optional destination warn about its server instead of failing."""
        if route.alias in unreachable:
            return _Note("skipped", "This optional destination is unreachable.")
        observation = evaluate()
        if not route.destination.optional or not isinstance(observation, Problem):
            return observation
        if observation.code not in {
            "probe-failed",
            "connection-closed",
            "login-refused",
        }:
            return observation
        if observation.code == "probe-failed":
            unreachable.add(route.alias)
        return _Note("warning", observation.message)

    checks = _Checks()
    checks.group("aliases", ((a.name, partial(_alias, env, a)) for a in aliases))
    checks.group("holders", ((h, partial(_holder, config, env, h)) for h in holders))
    checks.group(
        "tunnels",
        (
            (f"{t} on {h}", partial(check_tunnel, t, h))
            for h, tunnels in expected.items()
            for t in tunnels
        ),
    )
    checks.group(
        "routing",
        chain(
            ((r.alias, partial(check_route, r)) for r in vpn_routes),
            (
                (f"default route for {t} on {h}", partial(check_default, t, h))
                for h, tunnels in expected.items()
                for t in tunnels
                if config.tunnels[t].kind != "tailscale"
            ),
        ),
    )
    checks.group(
        "probes",
        (
            (r.alias, partial(of_destination, r, partial(check_probe, r)))
            for r in routes
        ),
    )
    # th master up opens a destination's first route only (OP-19).
    checks.group(
        "connections",
        (
            (r.alias, partial(of_destination, r, partial(_connection, env, r.alias)))
            for r in routes
            if r.destination.master
            and (r.holder or "direct") == r.destination.routes[0]
        ),
    )
    checks.group("keys", ((k, partial(_key, config, env, k)) for k in keys))
    checks.group(
        "logins",
        (
            (r.alias, partial(of_destination, r, partial(_login, env, r)))
            for r in routes
        ),
        skip="Disabled by --no-login." if no_login else "",
    )
    return {"checks": checks.rows}, checks.problems
