"""Validated configuration and its resolved defaults."""

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Holder:
    kind: str
    cpus: int | None = None
    memory: str | None = None
    disk: str | None = None
    ssh_port: int | None = None
    network: str | None = None
    start_timeout: str | None = None
    ssh: str | None = None
    vpn_mode: str | None = None


@dataclass(frozen=True)
class Tunnel:
    kind: str
    server: str | None = None
    user: str | None = None
    interface: str | None = None
    extra_hosts: tuple[str, ...] | None = None
    client_version: str | None = None
    entry: str | None = None
    client_os: str | None = None
    legacy_tls: bool | None = None
    device: str | None = None
    udp_port: int | None = None
    config: str | None = None
    password_command: tuple[str, ...] | None = None
    credentials: str | None = None


@dataclass(frozen=True)
class Destination:
    host: str
    routes: tuple[str, ...]
    port: int
    master: bool
    persist: str
    user: str | None = None
    tunnel: str | None = None
    key: str | None = None
    optional: bool = False


@dataclass(frozen=True)
class Key:
    file: str
    lifetime: str


@dataclass(frozen=True)
class SSH:
    persist: str
    alive_interval: int
    alive_count: int
    identity_agent: str | None = None


@dataclass(frozen=True)
class Config:
    default_holder: str | None
    holders: Mapping[str, Holder]
    tunnels: Mapping[str, Tunnel]
    destinations: Mapping[str, Destination]
    keys: Mapping[str, Key]
    ssh: SSH

    def tunnels_expected_on(self, holder: str) -> tuple[str, ...]:
        """Return tunnels used by destinations routed through this holder."""
        expected = {
            destination.tunnel
            for destination in self.destinations.values()
            if destination.tunnel is not None and holder in destination.routes
        }
        return tuple(name for name in self.tunnels if name in expected)
