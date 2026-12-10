"""Rules for configuration names, SSH aliases, and VPN interfaces."""

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

_NAME_LIMITS = {"tunnel": 12, "holder": 32, "destination": 32, "key": 32}
_INTERFACE_LIMIT = 15


def name_problems(
    kind: Literal["tunnel", "holder", "destination", "key"], name: str
) -> list[str]:
    """Report broken rules for a tunnel, holder, destination, or key name."""
    limit = _NAME_LIMITS[kind]
    label = f"{kind} name {name!r}"
    if not name:
        return [f"{label} is empty"]

    problems = []
    if re.search(r"[^a-z0-9-]", name):
        problems.append(
            f"{label} may contain only lowercase letters, digits, and hyphens"
        )
    if not "a" <= name[0] <= "z":
        problems.append(f"{label} must start with a lowercase letter")
    if len(name) > limit:
        problems.append(f"{label} exceeds the {limit}-character limit")
    return problems


@dataclass(frozen=True)
class AliasOrigin:
    """A destination and its route, or the name of a Lima holder."""

    kind: Literal["destination", "lima"]
    name: str
    route: str | None = None

    def __str__(self) -> str:
        if self.kind == "lima":
            return f"Lima holder {self.name!r}"
        if self.route == "direct":
            return f"destination {self.name!r} via direct route"
        return f"destination {self.name!r} through holder {self.route!r}"


@dataclass(frozen=True)
class Alias:
    name: str
    origin: AliasOrigin


@dataclass(frozen=True)
class AliasCollision:
    first: Alias
    second: Alias


def ssh_aliases(
    destinations: Mapping[str, Sequence[str]], holders: Mapping[str, str]
) -> tuple[list[Alias], list[AliasCollision]]:
    """Return aliases and all case-insensitive collision pairs in input order."""
    aliases = [
        Alias(
            destination if route == "direct" else f"{destination}-{route}",
            AliasOrigin("destination", destination, route),
        )
        for destination, routes in destinations.items()
        for route in routes
    ]
    aliases.extend(
        Alias(holder, AliasOrigin("lima", holder))
        for holder, kind in holders.items()
        if kind == "lima"
    )
    by_name: dict[str, list[Alias]] = defaultdict(list)
    collisions = []
    for alias in aliases:
        previous = by_name[alias.name.casefold()]
        collisions.extend(AliasCollision(first, alias) for first in previous)
        previous.append(alias)
    return aliases, collisions


def interface_problems(name: str) -> list[str]:
    """Report broken rules for a Linux interface name."""
    label = f"interface name {name!r}"
    if not name:
        return [f"{label} is empty"]

    problems = []
    if re.search(r"[^A-Za-z0-9_.-]", name):
        problems.append(
            f"{label} may contain only letters, digits, underscores, "
            "periods, and hyphens"
        )
    if len(name) > _INTERFACE_LIMIT:
        problems.append(f"{label} exceeds the {_INTERFACE_LIMIT}-character limit")
    if name.startswith("-"):
        problems.append(f"{label} must not start with a hyphen")
    if name in {".", ".."}:
        problems.append(f"{label} is reserved")
    return problems


def interface_name(tunnel: str, override: str | None = None) -> str:
    """Return the supplied override, or the default for the named tunnel."""
    return f"th-{tunnel}" if override is None else override
