"""Report the programs needed on the client and its configured holders."""

import platform
import re
from collections.abc import Mapping
from importlib import metadata

from .. import output, paths, run
from ..config import Config
from ..config.schema import OPENCONNECT_KINDS, VPN_KINDS
from ..errors import ActionFailed, Problem
from ..holder import interface, lima
from ..tunnel.openconnect import _NAMESPACE_FIXES
from .status import holder_problem, holder_state, holder_unreachable

_MINIMUM = {
    "ssh": "8.4",
    "limactl": ".".join(map(str, lima._MINIMUM_LIMA)),
    "python3": "3.11",
    "openvpn": "2.6",
}
_KNOWN_GOOD = {
    "openconnect": "9.12",
    "openvpn": "2.6.14",
    "vpn-slice": "0.16.1",
    "openconnect-sso": "0.8.1 with Python 3.11",
    "nft": "Alpine 3.23 template",
}
_PACKAGES = {
    "alpine": {
        "python3": "apk add python3",
        "openconnect": "apk add openconnect",
        "openvpn": "sudo apk add openvpn",
        "vpn-slice": "apk add vpn-slice",
        "dig": "apk add bind-tools",
        "nft": "apk add nftables",
    },
    "debian": {
        "openconnect": "sudo apt install openconnect",
        "openvpn": "sudo apt install openvpn",
        "vpn-slice": "uv tool install vpn-slice",
        "dig": "sudo apt install bind9-dnsutils",
        "gp-saml-gui": "sudo apt install gp-saml-gui",
    },
    "darwin": {
        "limactl": "brew install lima",
        "vpn-slice": "uv tool install vpn-slice",
    },
}
_SSO_INSTALL = (
    "uv tool install --python 3.11 --with 'setuptools<81' openconnect-sso==0.8.1"
)


def _system(
    os_id: str | None, id_like: list[str], platform_name: str
) -> tuple[str, str]:
    system = (os_id or platform_name).lower()
    family = next(
        (item for item in (system, *id_like) if item in _PACKAGES or item == "ubuntu"),
        system,
    )
    return system, "debian" if family == "ubuntu" else family


def _program(
    name: str, found: bool, version: str | None, family: str, kind: str
) -> dict:
    install = _PACKAGES.get(family, {}).get(name)
    if name == "openconnect-sso" and family in _PACKAGES:
        install = _SSO_INSTALL
    if kind == "lima" and name in {"python3", "nft"}:
        install = None
    return {
        "name": name,
        "required": True,
        "found": found,
        "version": version,
        "minimum": _MINIMUM.get(name),
        "known_good": _KNOWN_GOOD.get(name),
        "install": install,
    }


def _client(config: Config, env: Mapping[str, str]) -> dict:
    platform_name = platform.system()
    system, family = _system(*interface._os_release(env), platform_name)
    directories = {"ssh": {}}
    if any(holder.kind == "lima" for holder in config.holders.values()):
        directories["limactl"] = {"extra_dirs": ("/opt/homebrew/bin", "/usr/local/bin")}
    kinds = {tunnel.kind for tunnel in config.tunnels.values()}
    helper_dirs = {"before_path": (paths._home(env) / ".local/bin", "/usr/local/bin")}
    if "anyconnect" in kinds:
        directories["openconnect-sso"] = helper_dirs
    if "globalprotect" in kinds and platform_name != "Darwin":
        directories["gp-saml-gui"] = helper_dirs
    programs = []
    for name, lookup in directories.items():
        path = run.find_program(name, env=env, **lookup)
        version = interface.program_version(name, path, env) if path else None
        programs.append(_program(name, path is not None, version, family, "client"))
    if "globalprotect" in kinds and platform_name == "Darwin":
        try:
            version = metadata.version("pyobjc-framework-WebKit")
        except metadata.PackageNotFoundError:
            version = None
        programs.append(
            _program("PyObjC", version is not None, version, family, "client")
        )
    return {"where": "client", "system": system, "programs": programs}


def _holder(
    config: Config, name: str, env: Mapping[str, str], can_list_lima: bool
) -> dict:
    holder = config.holders[name]
    namespace = interface.holder_mode(holder) == "namespace"
    place = {"where": name, "system": None, "programs": []}
    if namespace:
        place["namespace"] = None
    if holder.kind == "lima" and not can_list_lima:
        return place
    state = holder_state(config, env, name)
    if problem := holder_problem(config, name, state):
        raise ActionFailed(problem, data=place)
    try:
        system = state.system
        place["system"], family = _system(
            system["id"], system["id_like"], system["platform"]
        )
        sections = ["namespace"] if namespace else []
        if not namespace or holder.kind == "lima":
            # The Lima guest's firewall needs nft from the general programs report.
            sections.append("programs")
        status, reply = interface.run_session(
            config,
            name,
            "report",
            env=env,
            timeout=30,
            read_only=True,
            batch=True,
            payload={
                "interface": interface.INTERFACE_VERSION,
                "sections": sections,
                "context": None,
                "tunnels": None,
                "hosts": [],
                "probes": [],
            },
        )
        if status or reply is None:
            raise ValueError("No programs report.")
        programs = reply["programs"] if "programs" in sections else []
        if namespace:
            capability = reply["namespace"]
            programs = [*programs, *capability["programs"]]
        observed = {
            entry["name"]: (entry["path"], entry["version"]) for entry in programs
        }
        if any(
            item is not None and not isinstance(item, str)
            for pair in observed.values()
            for item in pair
        ):
            raise ValueError("Invalid program path or version.")
        if namespace:
            place["namespace"] = {
                key: capability[key] for key in ("available", "reason", "detail")
            }
    except (ActionFailed, KeyError, TypeError, AttributeError, ValueError) as error:
        raise ActionFailed(holder_unreachable(config, name), data=place) from error
    kinds = {config.tunnels[tunnel].kind for tunnel in config.tunnels_expected_on(name)}
    required = []
    uses_vpn = bool(kinds.intersection(VPN_KINDS))
    uses_openconnect = bool(kinds.intersection(OPENCONNECT_KINDS))
    if uses_vpn:
        required.append("python3")
    if uses_openconnect:
        required.append("openconnect")
    if "openvpn" in kinds:
        required.append("openvpn")
    if uses_openconnect and not namespace:
        required.extend(("vpn-slice", "dig"))
    if uses_vpn and not namespace:
        required.extend(("ip", "sudo"))
    if holder.kind == "lima":
        required.append("nft")
    if "tailscale" in kinds:
        required.append("tailscale")
    for program in required:
        path, version = observed.get(program, (None, None))
        found = path is not None
        if program == "python3" and (namespace or holder.kind == "ssh"):
            found, version = True, state.python
        row = _program(program, found, version, family, holder.kind)
        if namespace and program in {"python3", "openconnect", "openvpn"}:
            row["install"] = None
        if namespace and program == "openconnect":
            row["minimum"] = "8.20"
        place["programs"].append(row)
    return place


def _version_parts(version: str) -> tuple[int, ...]:
    numeric = re.match(r"\d+(?:\.\d+)+", version)
    return tuple(map(int, numeric[0].split("."))) if numeric else ()


def _program_problem(
    where: str, program: dict, *, namespace: bool = False
) -> Problem | None:
    name = program["name"]
    minimum = program["minimum"]
    fix = program["install"] or f"Install {name} on {where}."
    if name == "PyObjC":
        fix = "Install TunnelHolder with the macos extra."
    elif namespace and name == "openconnect":
        fix = "Install openconnect under the home directory; see the holders page."
    elif namespace and name == "openvpn":
        fix = (
            f"Install OpenVPN {minimum} or newer under the home directory. "
            "See the holders page."
        )
    elif namespace and name == "python3":
        fix = (
            "Install Python 3.11 or newer under the home directory, for example with "
            f"uv python install 3.12, then run th holder provision {where}."
        )
    elif minimum and not program["install"] and program["found"]:
        fix = f"Install {name} {minimum} or newer on {where}."
    if not program["found"]:
        return Problem("program-missing", f"{where} needs {name}.", fix)
    if minimum and _version_parts(program["version"] or "") < _version_parts(minimum):
        found = program["version"] or "unknown version"
        return Problem(
            "program-outdated",
            f"{where} needs {name} {minimum} or newer (found {found}).",
            fix,
        )
    return None


def inspect(config: Config, env: Mapping[str, str]) -> tuple[dict, list[Problem]]:
    client = _client(config, env)
    places = [client]
    problems = []
    can_list_lima = True
    for program in client["programs"]:
        if problem := _program_problem("client", program):
            problems.append(problem)
            if program["name"] == "limactl":
                can_list_lima = False
    for name in config.holders:
        try:
            place = _holder(config, name, env, can_list_lima)
        except ActionFailed as error:
            problems.extend(error.problems)
            place = error.data or {"where": name, "system": None, "programs": []}
        places.append(place)
        capability = place.get("namespace")
        if (
            capability is not None
            and not capability["available"]
            and any(
                program["name"] in {"openconnect", "openvpn"}
                for program in place["programs"]
            )
        ):
            reason, detail = capability["reason"], capability["detail"]
            problems.append(
                Problem(
                    "namespace-unavailable",
                    f"{name} cannot use namespace mode: {reason} ({detail}).",
                    _NAMESPACE_FIXES[reason],
                )
            )
        for program in place["programs"]:
            if problem := _program_problem(
                name, program, namespace=capability is not None
            ):
                problems.append(problem)
    return {"places": places}, problems


def show(config: Config, report: dict) -> None:
    for place in report["places"]:
        where = place["where"]
        if capability := place.get("namespace"):
            status = (
                "available"
                if capability["available"]
                else f"unavailable ({capability['reason']})"
            )
            output.out(f"{where} namespace mode: {status}")
        for program in place["programs"]:
            name = program["name"]
            found = program["version"] or ("found" if program["found"] else "missing")
            details = []
            if program["minimum"]:
                details.append(f"minimum {program['minimum']}")
            if program["known_good"]:
                details.append(f"known good: {program['known_good']}")
            if name == "tailscale" and config.holders[where].kind != "lima":
                details.append("installed by the holder's user")
            note = f" ({', '.join(details)})" if details else ""
            output.out(f"{where} [{place['system']}] {name} {found}{note}")
