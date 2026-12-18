#!/usr/bin/python3 -I
"""Maintain the preferred DHCP bridge on a manually bridged Lima guest."""

import json
import re
import signal
import socket
import subprocess
import syslog
import time
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface

BRIDGE = "lima1"
NAT = "lima0"
POLL_INTERVAL = 20
RETRY_INTERVAL = 60
MANAGER_SOCKET = "/run/dhcpcd/sock"
COMMAND_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


class OperationError(Exception):
    """A failed read, probe, or DHCP manager request."""


@dataclass(frozen=True)
class Gateway:
    device: str
    address: IPv4Address
    source: IPv4Interface


@dataclass(frozen=True)
class Snapshot:
    defaults: list[dict]
    link_indices: tuple[int, int]
    nat: Gateway
    bridge: Gateway | IPv4Interface | None


def run(*args: str, operation: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            env={"PATH": COMMAND_PATH, "LC_ALL": "C"},
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise OperationError(operation) from None


def read_ip(*args: str, operation: str) -> list[dict]:
    result = run("ip", "-j", *args, operation=operation)
    if result.returncode or result.stderr:
        raise OperationError(operation)
    try:
        data = json.loads(result.stdout)
    except ValueError:
        raise OperationError(operation) from None
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise OperationError(operation)
    return data


def attached_link(device: str) -> dict | None:
    rows = read_ip("address", "show", "dev", device, operation=f"Cannot read {device}")
    if len(rows) != 1 or rows[0].get("ifname") != device:
        return None
    link = rows[0]
    flags = link.get("flags", [])
    if (
        link.get("link_type") == "ether"
        and type(link.get("ifindex")) is int
        and link["ifindex"] > 0
        and isinstance(flags, list)
        and "UP" in flags
        and "LOWER_UP" in flags
        and "DORMANT" not in flags
        and "NO-CARRIER" not in flags
    ):
        return link
    return None


def gateway(route: dict, link: dict) -> Gateway | None:
    if (
        route.get("protocol") != "dhcp"
        or route.get("type", "unicast") != "unicast"
        or route.get("flags") not in ([], ["onlink"], None)
        or "nhid" in route
    ):
        return None
    try:
        if not isinstance(route.get("gateway"), str):
            return None
        address = IPv4Address(route["gateway"])
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            return None
        addresses = link.get("addr_info", [])
        if not isinstance(addresses, list):
            return None
        for item in addresses:
            if not isinstance(item, dict) or item.get("family") != "inet":
                continue
            if item.get("local") != route.get("prefsrc") or not item.get("local"):
                continue
            source = IPv4Interface(f"{item['local']}/{item.get('prefixlen')}")
            if address == source.ip or address not in source.network:
                return None
            if source.network.prefixlen < 31 and address in (
                source.network.network_address,
                source.network.broadcast_address,
            ):
                return None
            return Gateway(route["dev"], address, source)
    except ValueError:
        return None
    return None


def retained_bridge_addresses(
    link: dict, bridge: Gateway | None
) -> list[IPv4Interface] | None:
    """Return zero or one dynamic addresses without a router, or None if unsafe."""
    addresses = link.get("addr_info")
    if not isinstance(addresses, list):
        return None
    retained = []
    for item in addresses:
        if not isinstance(item, dict):
            return None
        if item.get("family") == "inet6":
            continue
        if item.get("family") != "inet" or not isinstance(item.get("local"), str):
            return None
        try:
            address = IPv4Interface(f"{item['local']}/{item.get('prefixlen')}")
        except ValueError:
            return None
        # dhcpcd can assign a link-local address while waiting for a lease.
        if address.ip.is_link_local:
            continue
        if bridge is not None:
            if address != bridge.source:
                return None
        elif item.get("dynamic") is True and not retained:
            retained.append(address)
        else:
            return None
    return retained


def snapshot() -> Snapshot | None:
    defaults = read_ip(
        "-4", "route", "show", "default", operation="Cannot read IPv4 defaults"
    )
    if any(
        route.get("dst") != "default"
        or route.get("table", "main") not in ("main", 254)
        or type(route.get("metric", 0)) is not int
        or route.get("metric", 0) < 0
        or "nexthops" in route
        for route in defaults
    ):
        return None
    # A default without a metric has priority zero. Include duplicates at any metric.
    relevant = [
        route
        for route in defaults
        if route.get("dev") in (BRIDGE, NAT) or route.get("metric", 0) <= 100
    ]
    relevant.sort(key=lambda route: route.get("metric", 0))
    order = [(route.get("dev"), route.get("metric")) for route in relevant]
    link_default = None
    if order == [(NAT, 100), (BRIDGE, 1_000_050)]:
        # dhcpcd can add a low-priority IPv4LL default while looking for a lease.
        link_default = relevant.pop()
    elif order not in ([(NAT, 100)], [(BRIDGE, 50), (NAT, 100)]):
        return None
    nat_link = attached_link(NAT)
    bridge_link = attached_link(BRIDGE)
    if nat_link is None or bridge_link is None:
        return None
    nat = gateway(relevant[-1], nat_link)
    bridge = gateway(relevant[0], bridge_link) if len(relevant) == 2 else None
    if nat is None or (len(relevant) == 2 and bridge is None):
        return None
    retained = retained_bridge_addresses(bridge_link, bridge)
    if retained is None:
        return None
    if link_default is not None:
        # With no retained addresses, every IPv4 address here is link-local.
        sources = [
            item["local"]
            for item in bridge_link["addr_info"]
            if item["family"] == "inet"
        ]
        if retained or len(sources) != 1:
            return None
        if link_default != {
            "dst": "default",
            "dev": BRIDGE,
            "scope": "link",
            "prefsrc": sources[0],
            "metric": 1_000_050,
            "flags": [],
        }:
            return None
    indices = nat_link["ifindex"], bridge_link["ifindex"]
    return Snapshot(defaults, indices, nat, retained[0] if retained else bridge)


def gateway_replies(gateway: Gateway) -> bool:
    operation = f"ARP check failed on {gateway.device}"
    result = run(
        "/bin/busybox",
        "arping",
        "-f",
        "-c",
        "2",
        "-w",
        "3",
        "-I",
        gateway.device,
        "-s",
        str(gateway.source.ip),
        str(gateway.address),
        operation=operation,
    )
    if result.returncode not in (0, 1) or result.stderr:
        raise OperationError(operation)
    # BusyBox also exits 1 when sendto fails without printing an error.
    if result.returncode == 1 and not re.search(
        r"(?:^|\n)Sent 2 probe\(s\) \([012] broadcast\(s\)\)\n"
        r"Received 0 response\(s\) \(0 request\(s\), 0 broadcast\(s\)\)\n?\Z",
        result.stdout,
    ):
        raise OperationError(operation)
    return result.returncode == 0


def client_live(path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as manager:
            manager.settimeout(1)
            manager.connect(path)
    except FileNotFoundError:
        return False
    except OSError:
        raise OperationError(f"Cannot reach dhcpcd at {path}") from None
    return True


def verify_lease(address: IPv4Interface) -> None:
    operation = "Cannot confirm the Wi-Fi bridge lease"
    lease = run("dhcpcd", "-4", "-U", BRIDGE, operation=operation)
    if lease.returncode or lease.stderr:
        raise OperationError(operation)
    expected = {
        "interface": BRIDGE,
        "ip_address": str(address.ip),
        "subnet_mask": str(address.netmask),
    }
    for key, value in expected.items():
        matches = [
            line for line in lease.stdout.splitlines() if line.startswith(key + "=")
        ]
        if matches != [f"{key}={value}"]:
            raise OperationError(operation)


def request_dhcp(
    flag: str, operation: str, retained: IPv4Interface | None = None
) -> None:
    # Preserve working IPv6 on release and refresh all configured protocols on rebind.
    flags = ["-4", flag] if flag == "-k" else [flag]
    if not client_live(MANAGER_SOCKET):
        # Alpine networking can run a separate dhcpcd for each interface.
        if not client_live(f"/run/dhcpcd/{NAT}.sock"):
            raise OperationError("Cannot find dhcpcd for VZ NAT")
        if not client_live(f"/run/dhcpcd/{BRIDGE}.sock"):
            if flag != "-n" or retained is not None:
                raise OperationError("Cannot find dhcpcd for the Wi-Fi bridge")
            # Restart only this interface if its client has exited.
            flags = ["-b", "-n"]
    if retained is not None:
        verify_lease(retained)
    if run("dhcpcd", *flags, BRIDGE, operation=operation).returncode:
        raise OperationError(operation)


class Monitor:
    def __init__(self) -> None:
        self.miss: Snapshot | None = None
        self.mode: str | None = None
        self.retry_at = 0.0
        self.reported: dict[str, float] = {}

    def transition(self, mode: str, message: str) -> None:
        if self.mode != mode:
            syslog.syslog(syslog.LOG_INFO, message)
            self.mode = mode

    def warn(self, message: str) -> None:
        now = time.monotonic()
        if now >= self.reported.get(message, now):
            syslog.syslog(syslog.LOG_WARNING, message)
            self.reported[message] = now + 300

    def poll(self) -> None:
        try:
            self.check()
        except OperationError as error:
            self.miss = None
            self.warn(str(error))

    def check(self) -> None:
        previous_miss, self.miss = self.miss, None
        current = snapshot()
        if current is None:
            return
        if isinstance(current.bridge, Gateway):
            if gateway_replies(current.bridge):
                self.transition("bridge", "Wi-Fi bridge gateway is reachable")
            elif current != previous_miss:
                self.miss = current
            elif not gateway_replies(current.nat):
                self.warn("Wi-Fi bridge missed checks and VZ NAT did not reply")
            elif snapshot() == current:
                request_dhcp("-k", "Could not release the Wi-Fi bridge lease")
                self.transition(
                    "release", "Requested release of the unresponsive Wi-Fi lease"
                )
            return

        if not gateway_replies(current.nat):
            self.warn("VZ NAT gateway did not reply during Wi-Fi recovery")
            return
        if self.mode not in ("nat", "retry"):
            self.transition("nat", "VZ NAT is the current default")
        if time.monotonic() >= self.retry_at and snapshot() == current:
            self.retry_at = time.monotonic() + RETRY_INTERVAL
            request_dhcp("-n", "Could not request a Wi-Fi bridge lease", current.bridge)
            self.transition("retry", "Requested a Wi-Fi bridge lease")


def stop(_signum: int, _frame: object) -> None:
    raise SystemExit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, stop)
    syslog.openlog("tunnelholder-bridge", facility=syslog.LOG_DAEMON)
    monitor = Monitor()
    while True:
        started = time.monotonic()
        monitor.poll()
        time.sleep(max(0, POLL_INTERVAL - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
