import signal
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Lock
from types import SimpleNamespace

import pytest

from tunnelholder.config.model import SSH, Config, Destination, Holder, Tunnel
from tunnelholder.errors import ActionFailed, Problem
from tunnelholder.holder import interface, lima
from tunnelholder.sight import status as overview
from tunnelholder.tunnel import commands
from tunnelholder.tunnel.status import observe_holders, observe_tunnels


def _destination(host, port, tunnel, *holders):
    return Destination(host, holders, port, False, "1m", tunnel=tunnel)


def _entry(name, mode="system", process="running"):
    return {
        "name": name,
        "mode": mode,
        "process": process,
        "interface_present": process == "running",
        "helper": "running" if mode == "namespace" else None,
        "record": {"interface": f"{name}0", "started": "2026-01-01T00:00:00+00:00"},
    }


def _network(sections, hosts, probes, *, dev="live0"):
    report = {
        "probes": [
            {"host": host, "port": port, "ok": port != 443} for host, port in probes
        ],
    }
    if "routes" in sections:
        report["routes"] = {
            "hosts": {host: {"address": "127.0.0.1", "dev": dev} for host in hosts},
            "default": ["eth0"],
        }
    return report


def _backend():
    return {
        "backend_state": "Running",
        "device": "node",
        "paths": {"shared.example": "relay (nyc)", "peer.example": "relay (nyc)"},
    }


@pytest.mark.parametrize("command", ["detail", "overview"])
@pytest.mark.parametrize("network_lost", [False, True])
def test_status_queries_only_active_tunnels_and_shares_requests(
    monkeypatch, capsys, command, network_lost
):
    config = Config(
        "first",
        {"first": Holder("ssh"), "second": Holder("local")},
        {
            "down": Tunnel("anyconnect"),
            "live": Tunnel("anyconnect", extra_hosts=("extra.example",)),
            "absent": Tunnel("anyconnect"),
            "mismatch": Tunnel("anyconnect"),
            "wrong": Tunnel("anyconnect"),
            "tails": Tunnel("tailscale"),
        },
        {
            "inactive": _destination("inactive.example", 22, "down", "second"),
            "vpn": _destination("shared.example", 22, "live", "second"),
            "duplicate": _destination("shared.example", 22, "live", "second"),
            "gone": _destination("absent.example", 22, "absent", "second"),
            "bad": _destination("mismatch.example", 22, "mismatch", "second"),
            "other": _destination("wrong.example", 22, "wrong", "second"),
            "shared": _destination("shared.example", 22, "tails", "first", "second"),
            "peer": _destination("peer.example", 443, "tails", "second"),
        },
        {},
        SSH("1m", 30, 3),
    )
    sessions = {"first": [], "second": []}
    second_contacted = Event()
    rendered = []

    def render(config, env):
        rendered.append([])
        return rendered[-1]

    def run_session(config, holder, verb, *, payload=None, **options):
        assert options["read_only"] and options["batch"] and options["timeout"] == 20
        assert options["aliases"] is rendered[0]
        sessions[holder].append((verb, payload))
        if holder == "first":
            assert second_contacted.wait(5), "the other holder was queried serially"
            return 255, None
        second_contacted.set()
        if verb == "hello":
            return 0, {"interface": 3, "version": "0.4.0"}
        sections = payload["sections"]
        if sections == ["tunnels", "tailnet"]:
            return 0, {
                "tunnels": [
                    _entry("down", process="gone"),
                    _entry("live"),
                    _entry("mismatch", process="mismatch"),
                    _entry("wrong", mode="namespace"),
                ],
                "tailnet": _backend(),
            }
        assert sections == ["routes", "probes"]
        if network_lost:
            return 255, None
        return 0, _network(sections, payload["hosts"], payload["probes"])

    monkeypatch.setattr(interface, "run_session", run_session)
    monkeypatch.setattr(commands, "render", render)
    monkeypatch.setattr(overview, "render", render)
    if command == "detail":
        commands.status(
            SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
        )
        stdout = capsys.readouterr().out
        assert stdout.splitlines()[0] == "first: unreachable"
        assert stdout.index(
            "wrong on second: running in namespace mode"
        ) < stdout.index("tails on first: unreachable")
        assert "down on second: down\n" in stdout
        assert "absent on second: down\n" in stdout
        assert "mismatch on second: mismatch\n" in stdout
        assert "shared.example: relay (nyc)" in stdout
        assert (
            f"live on second: {'degraded' if network_lost else 'up'} via live0"
            in stdout
        )
        tails = "Running, node" + (", degraded" if network_lost else "")
        assert f"tails on second: {tails}\n" in stdout
        assert ("TCP shared.example:22: ok" in stdout) is not network_lost
        assert not any(
            f"{name}.example" in stdout
            for name in ("inactive", "absent", "wrong", "mismatch")
        )
    else:
        data, _, observed = overview.collect_status(config, {})
        assert observed
        assert [row["name"] for row in data["holders"]] == ["first", "second"]
        assert [
            (row["name"], row["holder"], row["state"]) for row in data["tunnels"]
        ] == [
            ("tails", "first", "unknown"),
            ("down", "second", "down"),
            ("live", "second", "degraded" if network_lost else "up"),
            ("absent", "second", "down"),
            ("mismatch", "second", "degraded"),
            ("wrong", "second", "degraded"),
            ("tails", "second", "degraded" if network_lost else "up"),
        ]
        assert (data["tunnels"][-1]["path"], data["tunnels"][-1]["region"]) == (
            "relay",
            "nyc",
        )

    assert len(rendered) == 1
    assert len(sessions["first"]) == 1
    first, second = sessions["second"][-2:]
    assert len(sessions["second"]) == (2 if command == "detail" else 3)
    assert first == (
        "report",
        {
            "interface": 3,
            "sections": ["tunnels", "tailnet"],
            "tunnels": ["down", "live", "absent", "mismatch", "wrong"],
            "context": None,
            "hosts": ["shared.example", "peer.example"],
            "probes": [],
        },
    )
    assert second == (
        "report",
        {
            "interface": 3,
            "sections": ["routes", "probes"],
            "tunnels": [],
            "context": None,
            "hosts": ["shared.example", "extra.example"],
            "probes": [("shared.example", 22), ("peer.example", 443)],
        },
    )


@pytest.mark.parametrize("fault", [None, "device", "default", "missing", "timeout"])
def test_system_probe_batches_preserve_routes_and_partial_results(monkeypatch, fault):
    vpns = {"live": Tunnel("anyconnect", extra_hosts=("extra.example",))}
    config = Config(
        "office",
        {"office": Holder("local")},
        {**vpns, "tails": Tunnel("tailscale")},
        {
            **{
                str(port): _destination("vpn.example", port, "live", "office")
                for port in range(1, 34)
            },
            "duplicate": _destination("vpn.example", 1, "live", "office"),
            "peer": _destination("peer.example", 22, "tails", "office"),
        },
        {},
        SSH("1m", 30, 3),
    )
    batches = []

    def run_session(config, holder, verb, *, payload, **options):
        sections = payload["sections"]
        if sections == ["tunnels", "tailnet"]:
            return 0, {"tunnels": [_entry("live")], "tailnet": _backend()}
        assert sections == ["routes", "probes"]
        batches.append((payload["hosts"], payload["probes"]))
        reply = _network(sections, payload["hosts"], payload["probes"])
        if len(batches) == 1:
            if fault == "device":
                reply["routes"]["hosts"]["vpn.example"]["dev"] = "wrong"
            elif fault == "default":
                reply["routes"]["default"].append("live0")
            elif fault == "missing":
                reply["probes"].pop()
            elif fault == "timeout":
                raise ActionFailed(Problem("timeout", "Local probes timed out."))
        return 0, reply

    monkeypatch.setattr(interface, "run_session", run_session)
    report = observe_tunnels(config, "office", vpns, ["tails"], {}, [])
    assert batches == [
        (["vpn.example", "extra.example"], [("vpn.example", p) for p in range(1, 33)]),
        (["vpn.example"], [("vpn.example", 33), ("peer.example", 22)]),
    ]
    vpn = report.vpns["live"]
    assert vpn.health() == ("degraded" if fault else "up")
    assert len(vpn.probes) == {"missing": 32, "timeout": 1}.get(fault, 33)
    assert report.tailnets["tails"].health() == "up"


@pytest.mark.parametrize("failed_section", ["tunnels", "routes"])
def test_provider_failure_keeps_independent_tailnet_observations(
    monkeypatch, capsys, failed_section
):
    config = Config(
        "office",
        {"office": Holder("local")},
        {"live": Tunnel("anyconnect"), "tails": Tunnel("tailscale")},
        {
            "vpn": _destination("vpn.example", 22, "live", "office"),
            "peer": _destination("peer.example", 22, "tails", "office"),
        },
        {},
        SSH("1m", 30, 3),
    )
    requests = []

    def run_session(config, holder, verb, *, payload=None, **options):
        if verb == "hello":
            return 0, {"interface": 3}
        sections = payload["sections"]
        requests.append(sections)
        if failed_section in sections:
            return 1, {}
        if sections == ["tunnels", "tailnet"]:
            return 0, {"tunnels": [_entry("live")], "tailnet": _backend()}
        if sections == ["tailnet"]:
            assert payload["hosts"] == ["peer.example"] and not payload["tunnels"]
            return 0, {"tailnet": _backend()}
        assert sections == ["probes"]
        assert not payload["hosts"] and payload["probes"] == [("peer.example", 22)]
        return 0, _network(sections, [], payload["probes"])

    monkeypatch.setattr(interface, "run_session", run_session)
    monkeypatch.setattr(overview, "render", lambda config, env: [])
    monkeypatch.setattr(commands, "render", lambda config, env: [])
    commands.status(
        SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
    )
    result = capsys.readouterr()
    assert "exit 1" in result.err
    assert "tails on office: Running, node" in result.out.splitlines()
    assert "TCP peer.example:22: ok" in result.out
    data, _, _ = overview.collect_status(config, {})
    assert [row["state"] for row in data["tunnels"]] == [
        "unknown" if failed_section == "tunnels" else "degraded",
        "up",
    ]
    expected = [
        ["tunnels", "tailnet"],
        ["tailnet"] if failed_section == "tunnels" else ["routes", "probes"],
        ["probes"],
    ]
    assert requests == expected * 2


@pytest.mark.parametrize("kind", ["local", "ssh"])
def test_only_local_probe_timeout_allows_independent_namespace_check(monkeypatch, kind):
    vpns = {"live": Tunnel("anyconnect")}
    config = Config(
        "office",
        {"office": Holder(kind, vpn_mode="namespace")},
        {**vpns, "tails": Tunnel("tailscale")},
        {"peer": _destination("peer.example", 22, "tails", "office")},
        {},
        SSH("1m", 30, 3),
    )
    contexts = []

    def run_session(config, holder, verb, *, payload, **options):
        sections = payload["sections"]
        if sections == ["tunnels", "tailnet"]:
            return 0, {"tunnels": [_entry("live", "namespace")], "tailnet": _backend()}
        if sections == ["probes"]:
            raise ActionFailed(Problem("timeout", "Timed out."))
        contexts.append(payload["context"])
        return 0, {**_network(sections, [], []), "context": {"available": True}}

    monkeypatch.setattr(interface, "run_session", run_session)
    report = observe_tunnels(config, "office", vpns, ["tails"], {}, [])
    assert contexts == (["live"] if kind == "local" else [])
    assert report.vpns["live"].health() == ("up" if kind == "local" else "degraded")
    assert report.tailnets["tails"].health() == "degraded"


@pytest.mark.parametrize("code", [1, 2, 255, -signal.SIGINT])
@pytest.mark.parametrize("kind", ["local", "lima"])
def test_namespace_network_uses_separate_requests_and_preserves_partial_results(
    monkeypatch, code, kind
):
    vpns = {name: Tunnel("anyconnect") for name in ("alpha", "beta", "idle")}
    config = Config(
        "holder",
        {"holder": Holder(kind, vpn_mode="namespace")},
        {**vpns, "tails": Tunnel("tailscale")},
        {
            name: _destination(f"{name}.example", 22, name, "holder")
            for name in (*vpns, "tails")
        },
        {},
        SSH("1m", 30, 3),
    )
    requests = []

    def run_session(config, holder, verb, *, payload, **options):
        requests.append(payload)
        sections = payload["sections"]
        if sections == ["tunnels", "tailnet"]:
            return 0, {
                "tunnels": [
                    _entry("alpha", mode="namespace"),
                    _entry("beta", mode="namespace"),
                    _entry("idle", mode="namespace", process="gone"),
                ],
                "tailnet": _backend(),
            }
        if payload["context"] == "alpha":
            return code, None
        reply = _network(sections, payload["hosts"], payload["probes"], dev="beta0")
        if payload["context"] is not None:
            reply["context"] = {"available": True}
        return 0, reply

    monkeypatch.setattr(interface, "run_session", run_session)
    report = observe_tunnels(config, "holder", vpns, ["tails"], {}, [])
    assert [vpn.health() for vpn in report.vpns.values()] == [
        "degraded",
        "up" if code == 1 else "degraded",
        "down",
    ]
    assert report.tailnets["tails"].health() == "up"
    assert report.network_failure.status == code
    assert [
        (request["sections"], request["context"], request["probes"])
        for request in requests
    ] == [
        (["tunnels", "tailnet"], None, []),
        (["probes"], None, [("tails.example", 22)]),
        (["routes", "probes"], "alpha", [("alpha.example", 22)]),
        *(
            [(["routes", "probes"], "beta", [("beta.example", 22)])]
            if code == 1
            else []
        ),
    ]


@pytest.mark.parametrize("lima_state", ["Stopped", None])
def test_detail_status_reads_lima_state_before_ssh(monkeypatch, capsys, lima_state):
    config = Config(
        "vm",
        {"vm": Holder("lima", ssh_port=2223)},
        {"vpn": Tunnel("anyconnect"), "tails": Tunnel("tailscale")},
        {},
        {},
        SSH("1m", 30, 3),
    )
    monkeypatch.setattr(lima, "instance_state", lambda name, env: lima_state)

    def no_ssh(*args, **kwargs):
        pytest.fail("status attempted to connect to a nonrunning Lima holder")

    monkeypatch.setattr(interface, "run_session", no_ssh)
    commands.status(
        SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
    )
    state = "stopped" if lima_state else "missing"
    assert capsys.readouterr().out.splitlines() == [
        f"vm: {state}",
        f"tails on vm: {state}",
    ]


def test_detail_status_checks_version_after_rejection_only(monkeypatch, capsys):
    config = Config(
        "old",
        {"interrupted": Holder("ssh"), "old": Holder("ssh")},
        {"vpn": Tunnel("anyconnect"), "tails": Tunnel("tailscale")},
        {},
        {},
        SSH("1m", 30, 3),
    )
    sessions = {"interrupted": [], "old": []}

    def session_args(config, holder, verb, *args, **options):
        sessions[holder].append(verb)
        if verb == "report" and holder == "interrupted":
            return [
                sys.executable,
                "-IB",
                "-c",
                "import signal\n"
                "signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
                "signal.raise_signal(signal.SIGINT)",
            ]
        if verb == "report":
            return ["/bin/sh", "-c", "exit 2"]
        return ["/bin/sh", "-c", """echo '{"interface": 1, "version": "0.99"}'"""]

    monkeypatch.setattr(interface, "session_args", session_args)
    with pytest.raises(ActionFailed, match="Could not observe tunnel status"):
        commands.status(
            SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
        )
    assert sessions == {"interrupted": ["report"], "old": ["report", "hello"]}
    stderr = capsys.readouterr().err
    assert f"could not read tunnel status (exit {-signal.SIGINT})" in stderr
    assert "It reports TunnelHolder 0.99, interface 1." in stderr
    assert "th holder provision old" in stderr


def test_detail_status_does_not_retry_a_timed_out_holder(monkeypatch):
    config = Config(
        "office",
        {"office": Holder("ssh")},
        {"vpn": Tunnel("anyconnect"), "tails": Tunnel("tailscale")},
        {},
        {},
        SSH("1m", 30, 3),
    )
    sessions = []

    def timeout(config, holder, verb, **options):
        sessions.append((holder, verb))
        raise ActionFailed(Problem("timeout", "SSH timed out."))

    monkeypatch.setattr(interface, "run_session", timeout)
    with pytest.raises(ActionFailed, match="Could not observe tunnel status"):
        commands.status(
            SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
        )
    assert sessions == [("office", "report")]


@pytest.mark.parametrize("command", ["detail", "overview"])
def test_status_interrupt_stops_follow_up_sessions(monkeypatch, command):
    config = Config(
        "first",
        {"first": Holder("ssh"), "second": Holder("ssh")},
        {"live": Tunnel("anyconnect")},
        {},
        {},
        SSH("1m", 30, 3),
    )
    started = Event()
    joining = Event()
    sessions = []
    shutdown = ThreadPoolExecutor.shutdown

    def join(pool, *args, **kwargs):
        joining.set()
        return shutdown(pool, *args, **kwargs)

    def run_session(config, holder, verb, **options):
        if holder == "first":
            assert started.wait(5)
            raise KeyboardInterrupt
        sessions.append(verb)
        started.set()
        # Finish the in-flight session once the client starts joining workers.
        assert joining.wait(5)
        if verb == "hello":
            return 0, {"interface": 3}
        return 0, {"tunnels": [_entry("live")]}

    monkeypatch.setattr(ThreadPoolExecutor, "shutdown", join)
    monkeypatch.setattr(interface, "run_session", run_session)
    with pytest.raises(KeyboardInterrupt):
        if command == "detail":
            commands.status(
                SimpleNamespace(config=config, env={}, args=SimpleNamespace(name=None))
            )
        else:
            overview.collect_status(config, {})
    assert sessions == ["report" if command == "detail" else "hello"]


def test_holder_queries_are_bounded_and_ordered():
    names = [str(number) for number in range(9)]
    started = Barrier(9)
    release = Event()
    lock = Lock()
    active = set()

    def query(name, cancelled):
        with lock:
            active.add(name)
        if name != "8":
            started.wait(5)
            assert release.wait(5)
        with lock:
            active.remove(name)
        return name

    with ThreadPoolExecutor(max_workers=1) as observer:
        results = observer.submit(lambda: list(observe_holders(names, query)))
        try:
            started.wait(5)
            with lock:
                assert active == set(names[:8])
        finally:
            release.set()
        assert results.result(timeout=5) == names
