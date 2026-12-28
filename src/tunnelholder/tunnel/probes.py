"""Describe TCP probes of destinations, separately from the tunnel's own state."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Literal

from .. import output

Result = Literal["ok", "refused", "no response"]
Traffic = Literal["confirmed", "unconfirmed"]
Dns = Literal["answered", "silent"]


def row(host: str, port: int, result: Result) -> dict:
    """Return one report row. Only a refusal adds a field to interface 3's rows."""
    reply = {"host": host, "port": port, "ok": result == "ok"}
    if result == "refused":
        reply["refused"] = True
    return reply


def result_of(probe: Mapping) -> Result:
    """Read a report row. Holders before 0.4.2 report a refusal as no response."""
    if probe["ok"]:
        return "ok"
    return "refused" if probe.get("refused") is True else "no response"


def traffic(probes: Iterable[Mapping], dns: Dns | None = None) -> Traffic | None:
    """Say whether a destination or the VPN's DNS answered.

    A refusal also proves a return path.
    """
    if dns == "answered":
        return "confirmed"
    results = [result_of(probe) for probe in probes]
    if not results and dns is None:
        return None
    return "unconfirmed" if set(results) <= {"no response"} else "confirmed"


def show_start(name: str, probes: Sequence[Mapping], dns: Dns | None = None) -> None:
    """Report a started tunnel and the destinations that did not accept a connection."""
    unreachable = {"no response": [], "refused": []}
    for probe in probes:
        if (result := result_of(probe)) != "ok":
            unreachable[result].append(f"{probe['host']}:{probe['port']}")
    if not any(unreachable.values()):
        output.note(f"Tunnel {name!r} is up.")
        return
    message = f"Tunnel {name!r} is up"
    if traffic(probes, dns) == "unconfirmed":
        message += ", traffic not confirmed"
    message += "."
    if silent := unreachable["no response"]:
        message += f" No TCP response from {', '.join(silent)}."
    if refused := unreachable["refused"]:
        message += f" Connection refused by {', '.join(refused)}."
    output.warn(message)
