import json
import subprocess
from types import SimpleNamespace

import pytest

from tunnelholder.guest import bridge


def default(device, gateway, source, metric):
    return {
        "dst": "default",
        "gateway": gateway,
        "dev": device,
        "protocol": "dhcp",
        "prefsrc": source,
        "metric": metric,
        "flags": [],
    }


def link(index, route):
    return {
        "ifindex": index,
        "ifname": route["dev"],
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "link_type": "ether",
        "addr_info": [{"family": "inet", "local": route["prefsrc"], "prefixlen": 24}],
    }


class Guest:
    def __init__(self):
        self.nat = default("lima0", "198.51.100.1", "198.51.100.12", 100)
        self.wifi = default("lima1", "192.0.2.1", "192.0.2.17", 50)
        self.user = default("eth0", "203.0.113.1", "203.0.113.23", 1002)
        self.defaults = [self.wifi, self.nat, self.user]
        self.links = {"lima0": link(4, self.nat), "lima1": link(5, self.wifi)}
        self.replies = {"lima0": (0, ""), "lima1": (0, "")}
        self.unanswered = (
            "Sent 2 probe(s) (0 broadcast(s))\n"
            "Received 0 response(s) (0 request(s), 0 broadcast(s))\n"
        )
        self.lease = (
            "interface=lima1\nip_address=192.0.2.17\nsubnet_mask=255.255.255.0\n"
        )
        self.after_probe = lambda device: None
        self.clients = {"sock"}
        self.refused = None
        self.dhcp_result = 0
        self.now = 0
        self.calls = []
        self.logs = []

    def connect(self, path):
        name = path.removeprefix("/run/dhcpcd/")
        assert name in ("sock", "lima0.sock", "lima1.sock")
        self.calls.append(("manager", name))
        if name == self.refused:
            raise ConnectionRefusedError
        if name not in self.clients:
            raise FileNotFoundError

    def run(self, args, *, timeout, **kwargs):
        assert timeout == 5
        self.calls.append(args)
        status, stdout, stderr = 0, "", ""
        match args:
            case ("ip", "-j", "-4", "route", "show", "default"):
                stdout = json.dumps(self.defaults)
            case ("ip", "-j", "address", "show", "dev", device):
                if device in self.links:
                    stdout = json.dumps([self.links[device]])
                else:
                    status, stderr = 1, "Cannot find device"
            case (
                "/bin/busybox",
                "arping",
                "-f",
                "-c",
                "2",
                "-w",
                "3",
                "-I",
                device,
                "-s",
                source,
                gateway,
            ):
                assert device in ("lima0", "lima1")
                route = self.nat if device == "lima0" else self.wifi
                assert (source, gateway) == (route["prefsrc"], route["gateway"])
                self.after_probe(device)
                if self.replies[device] is None:
                    raise subprocess.TimeoutExpired(args, timeout)
                status, stderr = self.replies[device]
                if status == 1:
                    stdout = self.unanswered
            case ("dhcpcd", "-4", "-U", "lima1"):
                if self.lease is None:
                    status = 1
                else:
                    stdout = self.lease
            case ("dhcpcd", "-4", "-k", "lima1") | ("dhcpcd", "-n", "lima1"):
                assert self.calls[-2] in (
                    ("manager", "sock"),
                    ("manager", "lima1.sock"),
                    ("dhcpcd", "-4", "-U", "lima1"),
                )
                status = self.dhcp_result
            case ("dhcpcd", "-b", "-n", "lima1"):
                assert self.clients == {"lima0.sock"}
                status = self.dhcp_result
            case _:
                pytest.fail(f"Unexpected command {args!r}")
        return subprocess.CompletedProcess(args, status, stdout, stderr)

    def enter_fallback(self):
        self.defaults.remove(self.wifi)
        self.links["lima1"]["addr_info"][0].update(local="169.254.13.4", prefixlen=16)

    @property
    def dhcp(self):
        return [args for args in self.calls if args[0] == "dhcpcd"]


@pytest.fixture
def guest(monkeypatch):
    state = Guest()

    class Manager:
        def __init__(self, family, kind):
            assert family == bridge.socket.AF_UNIX
            assert kind == bridge.socket.SOCK_STREAM

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            pass

        def settimeout(self, timeout):
            assert timeout == 1

        def connect(self, path):
            state.connect(path)

    monkeypatch.setattr(bridge.subprocess, "run", state.run)
    monkeypatch.setattr(bridge.syslog, "syslog", lambda _, msg: state.logs.append(msg))
    monkeypatch.setattr(bridge, "time", SimpleNamespace(monotonic=lambda: state.now))
    monkeypatch.setattr(bridge.socket, "socket", Manager)
    return state


def test_stale_bridge_falls_back_then_recovers(guest):
    monitor = bridge.Monitor()
    monitor.poll()
    guest.replies["lima1"] = (1, "")
    guest.now += 20
    monitor.poll()
    assert not guest.dhcp

    guest.now += 20
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]
    assert [call[8] for call in guest.calls if call[0] == "/bin/busybox"] == [
        "lima1",
        "lima1",
        "lima1",
        "lima0",
    ]
    assert guest.calls[-5:] == [
        ("ip", "-j", "-4", "route", "show", "default"),
        ("ip", "-j", "address", "show", "dev", "lima0"),
        ("ip", "-j", "address", "show", "dev", "lima1"),
        ("manager", "sock"),
        ("dhcpcd", "-4", "-k", "lima1"),
    ]

    guest.now += 20
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]

    guest.enter_fallback()
    guest.now += 20
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1"), ("dhcpcd", "-n", "lima1")]

    guest.now += 20
    guest.replies["lima1"] = (0, "")
    guest.defaults.insert(0, guest.wifi)
    guest.links["lima1"] = link(5, guest.wifi)
    monitor.poll()
    assert len(guest.dhcp) == 2
    assert guest.logs == [
        "Wi-Fi bridge gateway is reachable",
        "Requested release of the unresponsive Wi-Fi lease",
        "VZ NAT is the current default",
        "Requested a Wi-Fi bridge lease",
        "Wi-Fi bridge gateway is reachable",
    ]


@pytest.mark.parametrize("already_released", [True, False])
def test_per_interface_dhcp_restarts_only_the_released_bridge(guest, already_released):
    guest.clients = {"lima0.sock", "lima1.sock"}
    monitor = bridge.Monitor()
    if not already_released:
        guest.replies["lima1"] = (1, "")
        monitor.poll()
        guest.now += 20
        monitor.poll()
        assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]

    guest.enter_fallback()
    guest.links["lima1"]["addr_info"].clear()
    guest.clients.remove("lima1.sock")
    guest.now += 20
    monitor.poll()
    assert guest.dhcp[-1] == ("dhcpcd", "-b", "-n", "lima1")

    guest.clients.add("lima1.sock")
    guest.now += 60
    monitor.poll()
    assert guest.dhcp[-2:] == [
        ("dhcpcd", "-b", "-n", "lima1"),
        ("dhcpcd", "-n", "lima1"),
    ]


@pytest.mark.parametrize("client", ["lima0.sock", "lima1.sock"])
def test_release_requires_both_per_interface_clients(guest, client):
    guest.clients = {client}
    guest.replies["lima1"] = (1, "")
    monitor = bridge.Monitor()
    monitor.poll()
    monitor.poll()
    assert not guest.dhcp


@pytest.mark.parametrize("client", ["sock", "lima0.sock"])
def test_no_dhcp_over_static_bridge_address_without_default(guest, client):
    guest.clients = {client}
    guest.defaults.remove(guest.wifi)
    bridge.Monitor().poll()
    assert not guest.dhcp


@pytest.mark.parametrize("clients", [{"sock"}, {"lima0.sock", "lima1.sock"}])
def test_rebinds_live_dynamic_bridge_without_a_router(guest, clients):
    guest.clients = clients
    guest.defaults.remove(guest.wifi)
    guest.links["lima1"]["addr_info"][0]["dynamic"] = True
    monitor = bridge.Monitor()
    monitor.poll()
    guest.now += 20
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-U", "lima1"), ("dhcpcd", "-n", "lima1")]


@pytest.mark.parametrize(
    "problem",
    ["address", "mask", "device", "unreadable", "extra", "exited", "changed"],
)
def test_no_rebind_without_matching_live_lease(guest, problem):
    guest.defaults.remove(guest.wifi)
    addresses = guest.links["lima1"]["addr_info"]
    addresses[0]["dynamic"] = True
    match problem:
        case "address":
            guest.lease = guest.lease.replace("192.0.2.17", "192.0.2.18")
        case "mask":
            guest.lease = guest.lease.replace("255.255.255.0", "255.255.0.0")
        case "device":
            guest.lease = guest.lease.replace("lima1", "lima0")
        case "unreadable":
            guest.lease = None
        case "extra":
            addresses.append({**addresses[0], "local": "192.0.2.18"})
        case "exited":
            guest.clients = {"lima0.sock"}
        case "changed":
            guest.after_probe = lambda _: addresses.clear()

    bridge.Monitor().poll()
    assert all(call == ("dhcpcd", "-4", "-U", "lima1") for call in guest.dhcp)
    assert "192.0.2." not in " ".join(guest.logs)


@pytest.mark.parametrize(
    "result, summary",
    [
        ((0, ""), None),
        ((2, ""), None),
        ((1, "socket error"), None),
        (None, None),
        ((1, ""), ""),
        ((1, ""), "Sent 2 probe(s) (0 broadcast(s))"),
        (
            (1, ""),
            "Sent 1 probe(s) (0 broadcast(s))\n"
            "Received 0 response(s) (0 request(s), 0 broadcast(s))",
        ),
        (
            (1, ""),
            "Sent 0 probe(s) (0 broadcast(s))\n"
            "Received 0 response(s) (0 request(s), 0 broadcast(s))",
        ),
    ],
)
def test_reply_or_probe_failure_breaks_the_miss_streak(guest, result, summary):
    monitor = bridge.Monitor()
    guest.replies["lima1"] = (1, "")
    monitor.poll()
    complete = guest.unanswered
    if summary is not None:
        guest.unanswered = summary
    guest.replies["lima1"] = result
    monitor.poll()
    guest.unanswered = complete
    guest.replies["lima1"] = (1, "")
    monitor.poll()
    assert not guest.dhcp
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]


@pytest.mark.parametrize(
    "change",
    [
        "bridge-static",
        "nat-static",
        "bridge-metric",
        "nat-metric",
        "off-link-gateway",
        "bad-gateway",
        "missing-bridge",
        "missing-nat",
        "detached",
        "competing-default",
        "tied-default",
        "duplicate",
        "nat-unanswered",
        "nat-error",
        "non-main",
    ],
)
def test_refuses_unsafe_fallback(guest, change):
    guest.replies["lima1"] = (1, "")
    match change:
        case "bridge-static":
            guest.wifi["protocol"] = "static"
        case "nat-static":
            guest.nat["protocol"] = "static"
        case "bridge-metric":
            guest.wifi["metric"] = 60
        case "nat-metric":
            guest.nat["metric"] = 200
        case "off-link-gateway":
            guest.wifi["gateway"] = "203.0.113.1"
        case "bad-gateway":
            guest.wifi["gateway"] = "192.0.2.255"
        case "missing-bridge":
            del guest.links["lima1"]
        case "missing-nat":
            del guest.links["lima0"]
        case "detached":
            guest.links["lima1"]["flags"].remove("LOWER_UP")
        case "competing-default":
            del guest.user["metric"]
        case "tied-default":
            guest.user["metric"] = 100
        case "duplicate":
            guest.defaults.append({**guest.wifi, "metric": 200})
        case "nat-unanswered":
            guest.replies["lima0"] = (1, "")
        case "nat-error":
            guest.replies["lima0"] = (2, "")
        case "non-main":
            guest.wifi["table"] = 101

    monitor = bridge.Monitor()
    for _ in range(4):
        monitor.poll()
    assert not guest.dhcp
    assert not any(call[0] == "manager" for call in guest.calls)


@pytest.mark.parametrize("change", ["gateway", "source", "interface", "other-default"])
def test_requires_two_misses_on_the_same_snapshot(guest, change):
    monitor = bridge.Monitor()
    guest.replies["lima1"] = (1, "")
    monitor.poll()

    match change:
        case "gateway":
            guest.wifi["gateway"] = "192.0.2.2"
        case "source":
            guest.wifi["prefsrc"] = "192.0.2.18"
            guest.links["lima1"] = link(5, guest.wifi)
        case "interface":
            guest.links["lima1"]["ifindex"] = 7
        case "other-default":
            guest.user["metric"] = 1003

    monitor.poll()
    assert not guest.dhcp
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]


@pytest.mark.parametrize("fallback", [False, True])
def test_rechecks_routes_after_probing_nat(guest, fallback):
    monitor = bridge.Monitor()
    if fallback:
        guest.enter_fallback()
    else:
        guest.replies["lima1"] = (1, "")
        monitor.poll()

    def replace_default(device):
        if device == "lima0":
            guest.user["metric"] = 90

    guest.after_probe = replace_default
    monitor.poll()
    assert not guest.dhcp


@pytest.mark.parametrize(
    "problem", ["no-carrier", "nat-down", "manager-down", "bridge-client-down"]
)
def test_fallback_waits_for_conditions_to_recover(guest, problem):
    guest.enter_fallback()
    if problem == "no-carrier":
        guest.links["lima1"]["flags"].remove("LOWER_UP")
    elif problem == "nat-down":
        guest.replies["lima0"] = (1, "")
    elif problem == "manager-down":
        guest.refused = "sock"
    else:
        guest.clients = {"lima0.sock", "lima1.sock"}
        guest.refused = "lima1.sock"
    monitor = bridge.Monitor()
    monitor.poll()
    assert not guest.dhcp

    if problem == "no-carrier":
        guest.links["lima1"]["flags"].append("LOWER_UP")
    elif problem == "nat-down":
        guest.replies["lima0"] = (0, "")
    else:
        guest.refused = None
    guest.now = 60
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-n", "lima1")]


@pytest.mark.parametrize("link_default", [False, True])
def test_rebinds_link_local_bridge_once_per_minute(guest, link_default):
    guest.clients = {"lima0.sock", "lima1.sock"}
    guest.enter_fallback()
    if link_default:
        guest.defaults.append(
            {
                "dst": "default",
                "dev": "lima1",
                "scope": "link",
                "prefsrc": "169.254.13.4",
                "metric": 1_000_050,
                "flags": [],
            }
        )
    monitor = bridge.Monitor()
    for guest.now in range(0, 121, 20):
        monitor.poll()
        assert guest.dhcp == [("dhcpcd", "-n", "lima1")] * (guest.now // 60 + 1)


def test_fallback_retry_is_throttled_after_command_failure(guest):
    guest.enter_fallback()
    guest.links["lima1"]["addr_info"].clear()
    guest.dhcp_result = 1
    monitor = bridge.Monitor()
    monitor.poll()
    for guest.now in (20, 40, 59):
        monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-n", "lima1")]

    guest.now = 60
    monitor.poll()
    assert len(guest.dhcp) == 2
    assert guest.logs.count("Could not request a Wi-Fi bridge lease") == 1

    guest.dhcp_result = 0
    for guest.now in (120, 140, 160, 180):
        monitor.poll()
    assert len(guest.dhcp) == 4
    assert guest.logs.count("VZ NAT is the current default") == 1
    assert guest.logs.count("Requested a Wi-Fi bridge lease") == 1


def test_failed_release_requires_two_new_misses(guest):
    guest.replies["lima1"] = (1, "")
    guest.dhcp_result = 1
    monitor = bridge.Monitor()
    monitor.poll()
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")]
    assert "Could not release the Wi-Fi bridge lease" in guest.logs

    guest.dhcp_result = 0
    monitor.poll()
    assert len(guest.dhcp) == 1
    monitor.poll()
    assert guest.dhcp == [("dhcpcd", "-4", "-k", "lima1")] * 2
