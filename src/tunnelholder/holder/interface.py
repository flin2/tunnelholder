"""The holder protocol and its local and SSH transports."""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zipimport
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from fcntl import LOCK_EX, flock
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from .. import __version__, names, output, paths, run
from ..config.schema import FIELDS_BY_TABLE, VPN_KINDS, ComputedDefault, Field
from ..config.validate import _valid_host, _Validation
from ..errors import ActionFailed, ConfigError, Problem, TunnelHolderError
from ..ssh.masters import _has_control_path
from ..ssh.render import _option_value, render, socket_id
from ..tunnel.ovpn import valid_remote_host

if TYPE_CHECKING:
    from ..cli import Context
    from ..config import Config, Holder
    from ..ssh.render import RenderedAlias

INTERFACE_VERSION = 3
_MAX_JSON = 1024 * 1024
_WAIT = 120
_ID = re.compile(r"[0-9a-f]{24}")
_KINDS = (*VPN_KINDS, "tailscale")
_TUNNEL_FIELDS = (
    "kind",
    "server",
    "user",
    "interface",
    "client_version",
    "entry",
    "client_os",
    "legacy_tls",
    "device",
    "udp_port",
    "credentials",
)
_TERMINAL = {"start", "stop"}
_START_STOP_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "SUDO_ASKPASS")
_NO_INPUT = {"hello", "ready"}
_ID_VERBS = {"start", "ready", "feed"}
_JSON_VERBS = {"hello", "request", "ready", "report"}
_VERSIONED = {"hello", "request", "ready"}
# Fixed POSIX sh text without a newline, quote or backslash, so that the one
# quoted line reads the same under any login shell, fish and csh included; the
# login shell execs sh, which execs the agent, so the session's signals reach it.
_LAUNCHER = (
    'if [ -x "$HOME/.local/bin/tunnelholder" ]; then'
    ' p="$HOME/.local/bin/tunnelholder";'
    " elif [ -x /usr/local/bin/tunnelholder ]; then p=/usr/local/bin/tunnelholder;"
    ' else p=$(command -v tunnelholder) || exit 127; fi; exec "$p" "$@"'
)


def _invalid(message: str) -> ConfigError:
    return ConfigError(Problem("invalid-agent-input", message))


def _check_name(kind: Literal["tunnel", "holder"], name: object) -> None:
    if not isinstance(name, str):
        raise _invalid(f"A {kind} name must be a string.")
    problems = names.name_problems(kind, name)
    if problems:
        raise _invalid(problems[0])


def _check_kind(kind: object) -> None:
    if not isinstance(kind, str) or kind not in _KINDS:
        raise _invalid(f"A tunnel kind must be one of {', '.join(_KINDS)}.")


def _check_id(request_id: object) -> None:
    if not isinstance(request_id, str) or not _ID.fullmatch(request_id):
        raise _invalid(
            "A request ID must be exactly 24 lowercase hexadecimal characters."
        )


def _object_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _object(raw: bytes) -> dict:
    if len(raw) > _MAX_JSON:
        raise _invalid("An agent JSON object may use at most 1 MiB.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_pairs)
    except (ValueError, RecursionError):
        raise _invalid("Expected one UTF-8 JSON object.") from None
    if not isinstance(value, dict):
        raise _invalid("Expected one UTF-8 JSON object.")
    return value


def _message(*fields: str) -> dict:
    value = _object(sys.stdin.buffer.read(_MAX_JSON + 1))
    if value.keys() != {"interface", *fields}:
        raise _invalid("The agent message has missing or unrecognized fields.")
    _check_version(value["interface"])
    return value


def _check_version(version: object) -> None:
    if type(version) is not int or version != INTERFACE_VERSION:
        raise _invalid(
            f"The agent message must use interface version {INTERFACE_VERSION}."
        )


def _reply(value: dict) -> None:
    output.out(json.dumps(value, allow_nan=False))


def _hosts(hosts) -> None:
    if not isinstance(hosts, list) or any(
        not isinstance(host, str) or not _valid_host(host) for host in hosts
    ):
        raise _invalid("Hosts must be an array of host names or IPv4 addresses.")


def _probes(probes) -> None:
    if not isinstance(probes, list):
        raise _invalid("Probes must be an array of [host, port] pairs.")
    for pair in probes:
        if not isinstance(pair, list) or len(pair) != 2:
            raise _invalid("Probes must be an array of [host, port] pairs.")
        host, port = pair
        if not isinstance(host, str) or not _valid_host(host):
            raise _invalid("A probe host must be a host name or IPv4 address.")
        if type(port) is not int or not 1 <= port <= 65535:
            raise _invalid("A probe port must be an integer from 1 to 65535.")


def _remotes(remotes) -> None:
    if not isinstance(remotes, list) or not 1 <= len(remotes) <= 32:
        raise _invalid("OpenVPN remotes must be an array of 1 to 32 entries.")
    for remote in remotes:
        if not isinstance(remote, list) or len(remote) != 3:
            raise _invalid(
                "Each OpenVPN remote must be an array of [host, port, protocol]."
            )
        host, port, protocol = remote
        if not isinstance(host, str) or not valid_remote_host(host):
            raise _invalid(
                "An OpenVPN remote host must be a host name or IPv4 address."
            )
        if type(port) is not int or not 1 <= port <= 65535:
            raise _invalid("An OpenVPN remote port must be an integer from 1 to 65535.")
        if protocol not in ("udp", "tcp"):
            raise _invalid('An OpenVPN remote protocol must be "udp" or "tcp".')


def _defaulted_tunnel_fields(kind: str) -> Iterator[Field]:
    for field in _TUNNEL_FIELDS:
        row = FIELDS_BY_TABLE["tunnel"][field]
        if row.default is not None and (not row.kinds or kind in row.kinds):
            yield row


def _definition(tunnel) -> None:
    if not isinstance(tunnel, dict) or tunnel.keys() != {
        "name",
        "hosts",
        "probes",
        "remotes",
        *_TUNNEL_FIELDS,
    }:
        raise _invalid("The tunnel definition has missing or unrecognized fields.")
    name = tunnel["name"]
    _check_name("tunnel", name)
    kind = tunnel["kind"]
    if kind == "openvpn":
        if tunnel["user"] is not None:
            raise _invalid("An OpenVPN tunnel definition must have a null user.")
        if tunnel["credentials"] not in ("client", "holder", None):
            raise _invalid('OpenVPN credentials must be "client", "holder" or null.')
        _remotes(tunnel["remotes"])
    elif tunnel["remotes"] is not None or tunnel["credentials"] is not None:
        raise _invalid("Remotes and credentials apply only to OpenVPN.")
    fields = {key: tunnel[key] for key in _TUNNEL_FIELDS if tunnel[key] is not None}
    validation = _Validation(Path("agent request"))
    validation.read_fields("tunnel", ("tunnel", name), fields, fields=_TUNNEL_FIELDS)
    validation.finish("")
    for row in _defaulted_tunnel_fields(kind):
        if row.field != "credentials" and tunnel[row.field] is None:
            raise _invalid(f"The tunnel definition requires a value for {row.field!r}.")
    _hosts(tunnel["hosts"])
    _probes(tunnel["probes"])
    if tunnel["device"] is not None and "{" in tunnel["device"]:
        raise _invalid("The tunnel device must have its placeholders replaced.")
    if tunnel["kind"] in VPN_KINDS and not tunnel["hosts"]:
        raise _invalid(f"VPN tunnel {name!r} routes no hosts.")


@contextmanager
def _requests(env: Mapping[str, str]) -> Iterator[Path]:
    directory = paths.private_dir(
        paths.private_dir(paths.runtime_dir(env)) / "requests"
    )
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            # Lock the directory across reads and replacement of request files.
            flock(fd, LOCK_EX)
            yield directory
        finally:
            os.close(fd)
    except OSError as error:
        raise ActionFailed(
            Problem("request-storage", f"Cannot access holder requests: {error}.")
        ) from error


def _write(path: Path, saved: dict) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(saved, allow_nan=False).encode("utf-8"))
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _read(path: Path) -> dict:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ActionFailed(
            Problem(
                "request-storage", f"Holder request {path.stem} is not a regular file."
            )
        )
    try:
        saved = json.loads(path.read_bytes())
        if (
            isinstance(saved, dict)
            and isinstance(saved.get("body"), dict)
            and type(saved.get("expires")) in (int, float)
            and "progress" in saved
            and saved["progress"] in (None, "started", "sudo-passed", "ended")
        ):
            return saved
    except (ValueError, RecursionError):
        pass
    raise ActionFailed(
        Problem("request-storage", f"Holder request {path.stem} is malformed.")
    )


def _expired(saved: dict, now: float) -> bool:
    return saved["progress"] is None and now >= saved["expires"]


def _current(path: Path) -> dict:
    try:
        saved = _read(path)
    except FileNotFoundError:
        raise ActionFailed(
            Problem("unknown-request", f"Unknown holder request {path.stem}.")
        ) from None
    if _expired(saved, time.time()):
        raise ActionFailed(
            Problem("expired-request", f"Holder request {path.stem} expired.")
        )
    _check_version(saved["body"].get("interface"))
    return saved


def load_request(request_id: str, env: Mapping[str, str] = os.environ) -> dict:
    """Return the original request body for a known, unexpired ID."""
    _check_id(request_id)
    with _requests(env) as directory:
        return _current(directory / f"{request_id}.json")["body"]


def mark_request(
    request_id: str, progress: str, env: Mapping[str, str] = os.environ
) -> None:
    """Record one transition; claiming a request as started succeeds only once."""
    _check_id(request_id)
    previous = {
        "started": (None,),
        "sudo-passed": ("started",),
        "ended": ("started", "sudo-passed"),
    }
    if progress not in previous:
        raise ValueError(f"Unknown request progress {progress!r}")
    with _requests(env) as directory:
        path = directory / f"{request_id}.json"
        saved = _current(path)
        if saved["progress"] not in previous[progress]:
            raise ActionFailed(
                Problem(
                    "request-progress",
                    f"Cannot mark holder request {request_id} {progress}.",
                )
            )
        saved["progress"] = progress
        _write(path, saved)


def remove_request(request_id: str, env: Mapping[str, str] = os.environ) -> None:
    """Remove the runtime file once the start session has finished with it."""
    _check_id(request_id)
    with _requests(env) as directory:
        (directory / f"{request_id}.json").unlink(missing_ok=True)


def preflight(body: dict, env: Mapping[str, str]) -> tuple[bool, list[Problem]]:
    """Return whether the tunnel is running and any problems before start."""
    from ..tunnel import openconnect, openvpn

    if body["tunnel"]["kind"] == "openvpn":
        return openvpn.preflight(body, env)
    return openconnect.preflight(body, env)


def _os_release(env: Mapping[str, str]) -> tuple[str | None, list[str]]:
    """Return ID and the ID_LIKE words of the first os-release file found."""
    for path in paths.os_release_files(env):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        values = {}
        for line in text.splitlines():
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                continue
            if len(words) == 1 and "=" in words[0]:
                key, _, value = words[0].partition("=")
                values[key] = value
        return values.get("ID") or None, values.get("ID_LIKE", "").split()
    return None, []


def hello(ctx: Context) -> None:
    os_id, id_like = _os_release(ctx.env)
    _reply(
        {
            "interface": INTERFACE_VERSION,
            "version": __version__,
            "python": platform.python_version(),
            "system": {"platform": platform.system(), "id": os_id, "id_like": id_like},
        }
    )


def request(ctx: Context) -> None:
    reply = {
        "interface": INTERFACE_VERSION,
        "request": None,
        "running": False,
        "problems": [],
    }
    try:
        body = _message("client", "replace", "mode", "tunnel")
        if not isinstance(body["client"], str) or not re.fullmatch(
            r"[a-z0-9-]+", body["client"]
        ):
            raise _invalid("The client must be a normalized short host name.")
        if type(body["replace"]) is not bool:
            raise _invalid("Replace must be a boolean.")
        mode = body["mode"]
        if mode not in ("system", "namespace"):
            raise _invalid('Mode must be "system" or "namespace".')
        _definition(body["tunnel"])
        if mode == "namespace" and body["tunnel"]["kind"] == "tailscale":
            raise _invalid('A Tailscale tunnel must use "system" mode.')
        limit = paths.wait_limit(_WAIT, ctx.env)
        with _requests(ctx.env) as directory:
            now = time.time()
            for path in directory.glob("*.json"):
                if _ID.fullmatch(path.stem) and _expired(_read(path), now):
                    path.unlink()
        reply["running"], problems = preflight(body, ctx.env)
        if problems:
            raise ActionFailed(problems)
        with _requests(ctx.env) as directory:
            request_id = os.urandom(12).hex()
            while os.path.lexists(path := directory / f"{request_id}.json"):
                request_id = os.urandom(12).hex()
            _write(
                path, {"body": body, "progress": None, "expires": time.time() + limit}
            )
        reply["request"] = request_id
    except TunnelHolderError as failure:
        reply["problems"] = [asdict(problem) for problem in failure.problems]
        _reply(reply)
        raise
    _reply(reply)


def start(ctx: Context) -> None:
    from ..tunnel import handoff, tailscale

    request_id = ctx.args.id
    definition = load_request(request_id, ctx.env)["tunnel"]
    if definition["kind"] == "tailscale":
        tailscale.holder_start(request_id, definition, ctx.env)
    else:
        handoff.holder_start(request_id, ctx.env)


def feed(ctx: Context) -> None:
    from ..tunnel.handoff import holder_feed

    holder_feed(ctx.args.id, ctx.env)


def ready(ctx: Context) -> None:
    request_id = ctx.args.id
    try:
        _check_id(request_id)
        limit = paths.wait_limit(_WAIT, ctx.env)
        deadline = time.monotonic() + limit
        while True:
            with _requests(ctx.env) as directory:
                progress = _current(directory / f"{request_id}.json")["progress"]
            if progress == "sudo-passed":
                break
            if progress == "ended":
                raise ActionFailed(
                    Problem(
                        "request-ended", "The start session ended before readiness."
                    )
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ActionFailed(
                    Problem(
                        "ready-timeout",
                        f"The start session was not ready within {limit:g} s.",
                    )
                )
            time.sleep(min(0.05, remaining))
    except TunnelHolderError as failure:
        _reply(
            {
                "interface": INTERFACE_VERSION,
                "ready": False,
                "problems": [asdict(problem) for problem in failure.problems],
            }
        )
        raise
    _reply({"interface": INTERFACE_VERSION, "ready": True})


def stop(ctx: Context) -> None:
    from ..tunnel import openconnect, openvpn, tailscale
    from . import records

    name, kind = ctx.args.name, ctx.args.kind
    _check_name("tunnel", name)
    _check_kind(kind)
    with openconnect._change(ctx.env):
        record = records.read(name, ctx.env)
        if kind == "tailscale" and openconnect._live_record(record, ctx.env) is None:
            tailscale.holder_stop(ctx.env)
        elif record is not None and record["definition"].get("kind") == "openvpn":
            openvpn.stop(name, record, ctx.env)
        else:
            openconnect._stop_locked(name, record, ctx.env)


def report_tunnels(tunnels: list[str] | None, env: Mapping[str, str]) -> list:
    from ..tunnel import openconnect

    return openconnect.report_tunnels(tunnels, env)


def report_routes(hosts: list[str], env: Mapping[str, str]) -> dict:
    from ..tunnel import openconnect

    return openconnect.report_routes(hosts, env)


def report_probes(probes: list[list], env: Mapping[str, str]) -> list:
    from ..tunnel import openconnect

    return openconnect.report_probes(probes, env)


def report_tailnet(hosts: list[str], env: Mapping[str, str]) -> dict | None:
    from ..tunnel import tailscale

    return tailscale.report_tailnet(hosts, env)


def report_namespace(env: Mapping[str, str]) -> dict:
    from ..tunnel import openconnect

    return openconnect.report_namespace(env)


def report_context(
    context: str,
    sections: list[str],
    hosts: list[str],
    probes: list[list],
    env: Mapping[str, str],
) -> dict:
    from ..tunnel import openconnect

    return openconnect.report_context(context, sections, hosts, probes, env)


def program_version(name: str, executable: str, env: Mapping[str, str]) -> str | None:
    """Query one executable with input closed and keep only its version number."""
    flag = {"dig": "-v", "ip": "-V", "ssh": "-V", "tailscale": "version"}.get(
        name, "--version"
    )
    try:
        result = run.run(
            [executable, flag],
            timeout=2,
            input=b"",
            env={**env, "LC_ALL": "C"},
            check=False,
            text=False,
        )
    except (ActionFailed, OSError):
        return None
    if result.returncode and name != "openvpn":
        return None
    reply = (result.stdout + b"\n" + result.stderr).decode(errors="replace")
    lines = reply.splitlines()
    if name == "openvpn":
        first = next((line for line in lines if line.startswith("OpenVPN ")), "")
        match = re.search(r"\d+(?:\.\d+)+", first)
        return match[0] if match else None
    for line in lines:
        # OpenConnect can print the version of its TLS library as well.
        if name == "openconnect" and not line.lower().startswith("openconnect "):
            continue
        if name == "ssh" and not line.startswith("OpenSSH_"):
            continue
        match = re.search(r"(?<![a-zA-Z0-9.])v?(\d+(?:\.\d+)+(?:p\d+)?)", line)
        if match:
            return match[1]
    return None


def report_programs(env: Mapping[str, str]) -> list:
    vpn_directories = ("/usr/sbin", "/usr/local/sbin", "/usr/bin")
    directories = {
        "openconnect": vpn_directories,
        "openvpn": vpn_directories,
        "vpn-slice": ("/usr/local/bin", paths._home(env) / ".local/bin"),
    }
    programs = []
    for name in (
        "python3",
        "openconnect",
        "openvpn",
        "vpn-slice",
        "dig",
        "ip",
        "sudo",
        "nft",
        "tailscale",
    ):
        path = run.find_program(name, before_path=directories.get(name, ()), env=env)
        # Finding sudo is sufficient. The report never invokes it.
        version = program_version(name, path, env) if path and name != "sudo" else None
        programs.append({"name": name, "path": path, "version": version})
    return programs


def report(ctx: Context) -> None:
    try:
        body = _message("sections", "context", "tunnels", "hosts", "probes")
        providers = {
            "tunnels": (report_tunnels, (body["tunnels"],)),
            "routes": (report_routes, (body["hosts"],)),
            "probes": (report_probes, (body["probes"],)),
            "tailnet": (report_tailnet, (body["hosts"],)),
            "programs": (report_programs, ()),
            "namespace": (report_namespace, ()),
        }
        sections = body["sections"]
        if not isinstance(sections, list) or any(
            not isinstance(section, str) or section not in providers
            for section in sections
        ):
            raise _invalid("Sections must be an array of recognized section names.")
        context = body["context"]
        if context is not None:
            _check_name("tunnel", context)
            if set(sections) - {"routes", "probes"}:
                raise _invalid("A tunnel context allows only routes and probes.")
            if body["tunnels"] != []:
                raise _invalid("Tunnels must be an empty array with a tunnel context.")
        elif body["tunnels"] is not None:
            if not isinstance(body["tunnels"], list):
                raise _invalid("Tunnels must be an array of tunnel names or null.")
            for name in body["tunnels"]:
                _check_name("tunnel", name)
        _hosts(body["hosts"])
        _probes(body["probes"])
        if context is not None:
            reply = report_context(
                context, sections, body["hosts"], body["probes"], ctx.env
            )
        else:
            reply = {}
            network = {"routes", "probes"}
            for section in sections:
                if section in reply:
                    continue
                if section in network and network.issubset(sections):
                    from ..tunnel import openconnect

                    reply.update(
                        openconnect.report_network(
                            body["hosts"], body["probes"], ctx.env
                        )
                    )
                    continue
                provider, args = providers[section]
                reply[section] = provider(*args, ctx.env)
    except TunnelHolderError:
        _reply({})
        raise
    _reply(reply)


def _client_name() -> str:
    return re.sub(r"[^a-z0-9-]", "-", socket.gethostname().partition(".")[0].lower())


def _holder(config: Config, name: str) -> Holder:
    _check_name("holder", name)
    try:
        return config.holders[name]
    except KeyError:
        raise _invalid(f"No holder named {name!r} is configured.") from None


def build_definition(
    config: Config,
    tunnel_name: str,
    holder_name: str,
    *,
    remotes: Iterable[tuple[str, int, str]] | None = None,
    asks_credentials: bool = True,
) -> dict:
    """Build the tunnel member of a request for one holder."""
    _holder(config, holder_name)
    _check_name("tunnel", tunnel_name)
    try:
        tunnel = config.tunnels[tunnel_name]
    except KeyError:
        raise _invalid(f"No tunnel named {tunnel_name!r} is configured.") from None
    probes = list(
        dict.fromkeys(
            (dest.host, dest.port)
            for dest in config.destinations.values()
            if dest.tunnel == tunnel_name and holder_name in dest.routes
        )
    )
    hosts = list(
        dict.fromkeys([*(host for host, _ in probes), *(tunnel.extra_hosts or ())])
    )
    if tunnel.kind in VPN_KINDS and not hosts:
        raise _invalid(
            f"VPN tunnel {tunnel_name!r} routes no hosts through {holder_name!r}."
        )
    fields = {key: getattr(tunnel, key) for key in _TUNNEL_FIELDS}
    for row in _defaulted_tunnel_fields(tunnel.kind):
        if fields[row.field] is None:
            fields[row.field] = (
                names.interface_name(tunnel_name)
                if row.default is ComputedDefault.INTERFACE
                else row.default
            )
    if tunnel.kind == "openvpn":
        fields["user"] = None
    if tunnel.kind != "openvpn" or not asks_credentials:
        fields["credentials"] = None
    if (device := fields["device"]) is not None:
        fields["device"] = device.format(client=_client_name(), holder=holder_name)
    return {
        "name": tunnel_name,
        **fields,
        "hosts": hosts,
        "probes": [list(p) for p in probes],
        "remotes": (
            [list(remote) for remote in remotes]
            if tunnel.kind == "openvpn" and remotes is not None
            else None
        ),
    }


def holder_mode(holder: Holder) -> str:
    """Return the holder's effective VPN mode."""
    if holder.kind in ("ssh", "local"):
        return holder.vpn_mode or "system"
    return "system"


def request_payload(
    config: Config,
    tunnel_name: str,
    holder_name: str,
    *,
    replace: bool,
    remotes: Iterable[tuple[str, int, str]] | None = None,
    asks_credentials: bool = True,
) -> dict:
    """Build the whole request message."""
    tunnel = build_definition(
        config,
        tunnel_name,
        holder_name,
        remotes=remotes,
        asks_credentials=asks_credentials,
    )
    mode = (
        holder_mode(config.holders[holder_name])
        if tunnel["kind"] in VPN_KINDS
        else "system"
    )
    return {
        "interface": INTERFACE_VERSION,
        "client": _client_name(),
        "replace": replace,
        "mode": mode,
        "tunnel": tunnel,
    }


def _local_command() -> list[str]:
    """Run this copy: its archive when imported from a zipapp, else the module."""
    loader = __spec__.loader
    if isinstance(loader, zipimport.zipimporter):
        return [sys.executable, os.path.abspath(loader.archive)]
    return [sys.executable, "-P", "-m", "tunnelholder"]


def _effective(settings: str, keyword: str) -> str | None:
    """Return the value that ssh -G printed for one keyword."""
    for line in settings.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and fields[0] == keyword:
            return fields[1].strip()
    return None


def _check_lima_pin(
    target: str, written: dict[str, str], settings: str, env: Mapping[str, str]
) -> None:
    pinned = paths.ssh_known_hosts_path(target, env).absolute()
    expected = {
        "hostname": written["HostName"],
        "port": written["Port"],
        "userknownhostsfile": str(pinned),
    }
    found = {keyword: _effective(settings, keyword) for keyword in expected}
    if found != expected:
        differences = "; ".join(
            f"{keyword} {found[keyword]!r}, expected {value!r}"
            for keyword, value in expected.items()
            if found[keyword] != value
        )
        raise ActionFailed(
            Problem(
                "holder-ssh-alias",
                f"SSH alias {target!r} does not reach Lima holder "
                f"{target!r}: {differences}.",
                "Run th ssh install, then th ssh check.",
            )
        )


_STATUS_OPTIONS = (
    "-o",
    "RemoteCommand=none",
    "-o",
    "ControlMaster=no",
    *run.SSH_BATCH_OPTIONS,
)


def _status_proxy(
    written: dict[str, str],
    settings: str,
    aliases: Mapping[str, RenderedAlias],
    env: Mapping[str, str],
) -> list[str]:
    """Override only an effective generated SSH hop, including its own route."""
    jump = written.get("ProxyJump")
    relay = written.get("ProxyCommand")
    if jump and jump == _effective(settings, "proxyjump"):
        host = _effective(settings, "hostname")
        port = _effective(settings, "port")
        target = jump
        hop = ["-W", f"[{host}]:{port}", "--", target]
    elif relay and relay == _effective(settings, "proxycommand"):
        # Only parse our rendered command. Local namespace relays do not use SSH.
        command = shlex.split(relay.replace("%%", "%"))
        if command[0] != "ssh":
            return []
        target, remote = command[-2:]
        hop = ["-T", "--", target, remote]
    else:
        return []

    options = list(_STATUS_OPTIONS)
    if alias := aliases.get(target):
        query, _ = run.ssh_command(["-G", *options, *hop], env)
        effective = run.run(query, timeout=5, env=env).stdout
        child = dict(alias.options)
        if alias.origin.kind == "lima":
            _check_lima_pin(target, child, effective, env)
        options.extend(_status_proxy(child, effective, aliases, env))
    argv, _ = run.ssh_command([*options, *hop], env)
    # Each enclosing ProxyCommand expands percent tokens before running its shell.
    proxy = shlex.join(argv).replace("%", "%%")
    override = ["-o", f"ProxyCommand={proxy}"]
    if jump and _has_control_path(settings):
        # ControlPath tokens %C and %j can depend on the original ProxyJump.
        control = _effective(settings, "controlpath")
        assert control is not None
        value = _option_value("ControlPath", control)
        if value != written["ControlPath"]:
            override.extend(["-o", f"ControlPath={value}"])
    return override


def ssh_options(
    config: Config,
    holder_name: str,
    *,
    read_only: bool = False,
    batch: bool = False,
    no_input: bool = False,
    remote_command: str | None = None,
    credential_relay: bool = False,
    aliases: Sequence[RenderedAlias] | None = None,
    env: Mapping[str, str] = os.environ,
) -> tuple[str, list[str]]:
    """Return the remote holder's target and SSH options.

    A Lima holder's alias must reach the endpoint its generated stanza names.
    Sessions using the same configuration and environment can share rendered aliases.
    """
    holder = _holder(config, holder_name)
    target = holder_name if holder.kind == "lima" else holder.ssh
    assert target is not None
    query_options = run.SSH_BATCH_OPTIONS if no_input else ()
    query_args = ["-G", *query_options, "--", target]
    by_name = {}
    if read_only and batch and aliases and not credential_relay and not no_input:
        by_name = {alias.name: alias for alias in aliases}
    stanza = dict(by_name[target].options) if target in by_name else {}
    routed = "ProxyJump" in stanza or "ProxyCommand" in stanza
    if routed:
        # Match command may select a different proxy for hello and report.
        query_args = ["-G", *_STATUS_OPTIONS, "-T", "--", target]
        if remote_command is not None:
            query_args.append(remote_command)
    query, _ = run.ssh_command(query_args, env)
    settings = run.run(query, timeout=5, env=env).stdout
    control_master = _effective(settings, "controlmaster")
    asks = control_master in {"ask", "autoask"}
    if no_input and not asks and remote_command is not None:
        # Match command can select a confirming master even on an automatic alias.
        query, _ = run.ssh_command(
            [
                "-G",
                *query_options,
                "-o",
                "RemoteCommand=none",
                "--",
                target,
                remote_command,
            ],
            env,
        )
        effective = run.run(query, timeout=5, env=env).stdout
        asks = _effective(effective, "controlmaster") in {"ask", "autoask"}
    if no_input and asks:
        raise ActionFailed(
            Problem(
                "no-input-confirm",
                f"The SSH connection to holder {holder_name!r} asks for confirmation "
                "(ControlMaster ask or autoask), which --no-input cannot give.",
                "Run the command without --no-input.",
            )
        )
    if holder.kind == "lima":
        # A stanza of the user's own that matches the alias first, or a missing
        # generated one, would send the holder's commands to another machine.
        if aliases is None:
            aliases = render(config, env)
        written = next(
            (
                dict(alias.options)
                for alias in aliases
                if alias.origin.kind == "lima" and alias.name == target
            ),
            None,
        )
        if written is None:
            raise ActionFailed(
                Problem(
                    "holder-ssh-alias",
                    f"No generated SSH alias for Lima holder {holder_name!r}.",
                    "Run th ssh install, then th ssh check.",
                )
            )
        _check_lima_pin(target, written, settings, env)
    # Command-line values come first, so they override the user's configuration.
    options = ["-o", "RemoteCommand=none"]
    if credential_relay:
        # A shared master would use its own liveness settings.
        options.extend(["-o", "ControlPath=none", "-o", "ControlMaster=no"])
        options.extend(["-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"])
        options.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
        return target, options
    if read_only:
        options.extend(["-o", "ControlMaster=no"])
    elif control_master == "false":
        options.extend(["-o", "ControlMaster=auto"])
    if not _has_control_path(settings):
        if aliases is None:
            aliases = render(config, env)
        generated = next(
            (
                alias.socket_path
                for alias in aliases
                if alias.name.casefold() == target.casefold()
            ),
            None,
        )
        directory = paths.ssh_control_dir(env).absolute()
        control = (
            generated if generated is not None else directory / socket_id([target])
        )
        if not read_only:
            paths.private_dir(directory)
        value = _option_value("ControlPath", str(control))
        options.extend(["-o", f"ControlPath={value}"])
    if not read_only and _effective(settings, "controlpersist") == "no":
        options.extend(["-o", "ControlPersist=60"])
    if batch or no_input:
        options.extend(run.SSH_BATCH_OPTIONS)
    if routed:
        options.extend(_status_proxy(stanza, settings, by_name, env))
    return target, options


def session_args(
    config: Config,
    holder_name: str,
    verb: str,
    argument: str | None = None,
    *,
    kind: str | None = None,
    request: str | None = None,
    tailnet_start_timeout: int | None = None,
    read_only: bool = False,
    batch: bool = False,
    no_input: bool = False,
    aliases: Sequence[RenderedAlias] | None = None,
    env: Mapping[str, str] = os.environ,
) -> list[str]:
    """Build a holder command, including a terminal flag for start and stop."""
    if verb != "credentials" and request is not None:
        raise _invalid("Only credentials takes the --request option.")
    if verb == "stop":
        _check_name("tunnel", argument)
        _check_kind(kind)
    elif kind is not None:
        raise _invalid("Only stop takes a tunnel kind.")
    elif verb == "credentials":
        _check_name("tunnel", argument)
        _check_id(request)
    elif verb in _ID_VERBS:
        _check_id(argument)
    elif verb not in _JSON_VERBS or argument is not None:
        raise _invalid("Invalid holder command or argument.")
    holder = _holder(config, holder_name)
    launcher = _LAUNCHER
    if tailnet_start_timeout is not None:
        from ..tunnel.tailscale import START_TIMEOUT_ENV

        if (
            verb != "start"
            or holder.kind != "lima"
            or type(tailnet_start_timeout) is not int
            or tailnet_start_timeout <= 0
        ):
            raise _invalid("A tailnet start timeout applies only to a Lima start.")
        launcher = f"export {START_TIMEOUT_ENV}={tailnet_start_timeout}; {launcher}"
    command = ["agent", verb]
    if argument is not None:
        command.append(argument)
    if kind is not None:
        command.append(kind)
    if request is not None:
        command.extend(["--request", request])
    if holder.kind == "local":
        return [*_local_command(), *command]

    if no_input and verb in _TERMINAL:
        launcher = f"unset {' '.join(_START_STOP_ENV)}; {launcher}"
    remote = shlex.join(["exec", "/bin/sh", "-c", launcher, "tunnelholder", *command])
    target, shared = ssh_options(
        config,
        holder_name,
        read_only=read_only,
        batch=batch,
        no_input=no_input,
        remote_command=remote,
        credential_relay=verb == "credentials",
        aliases=aliases,
        env=env,
    )
    if verb in _TERMINAL:
        options = ["-T", "-n", "-o", "ForwardX11=no"] if no_input else ["-t"]
    else:
        options = ["-T"]
        if verb in _NO_INPUT:
            options.append("-n")
    argv, _ = run.ssh_command([*options, *shared, "--", target, remote], env)
    return argv


def local_start_stop_env(env: Mapping[str, str]) -> dict[str, str]:
    """Disable local sudo askpass without removing the client's login display."""
    return {key: value for key, value in env.items() if key not in _START_STOP_ENV}


def run_session(
    config: Config,
    holder_name: str,
    verb: str,
    argument: str | None = None,
    *,
    kind: str | None = None,
    tailnet_start_timeout: int | None = None,
    payload: dict | str | None = None,
    read_only: bool = False,
    batch: bool = False,
    no_input: bool = False,
    timeout: float = 180,
    aliases: Sequence[RenderedAlias] | None = None,
    env: Mapping[str, str] = os.environ,
) -> tuple[int, dict | None]:
    """Run one session and return its status and JSON reply, when present."""
    argv = session_args(
        config,
        holder_name,
        verb,
        argument,
        kind=kind,
        tailnet_start_timeout=tailnet_start_timeout,
        read_only=read_only,
        batch=batch,
        no_input=no_input,
        aliases=aliases,
        env=env,
    )
    data = (
        json.dumps(payload, allow_nan=False) if isinstance(payload, dict) else payload
    )
    if data is None and verb in _NO_INPUT:
        data = ""  # A local child reads end of file, as ssh -n gives a remote one.
    stdin = None
    if no_input and verb in _TERMINAL:
        stdin, data = subprocess.DEVNULL, None
        if config.holders[holder_name].kind == "local":
            env = local_start_stop_env(env)
    capture = verb not in _TERMINAL and verb != "feed"
    result = run.run(
        argv,
        timeout=timeout,
        input=None if data is None else data.encode("utf-8"),
        stdin=stdin,
        env=env,
        capture=capture,
        check=False,
        text=False,
    )
    if (
        not capture
        or result.returncode == 127
        or (result.returncode and not result.stdout)
    ):
        return result.returncode, None
    try:
        reply = _object(result.stdout)
    except ConfigError:
        raise ActionFailed(
            Problem(
                "holder-reply",
                f"Holder {holder_name!r} returned invalid JSON for {verb}.",
            )
        ) from None
    _check_reply(holder_name, verb, result.returncode, reply, payload)
    return result.returncode, reply


class HolderVersionMismatch(ActionFailed):
    """An incompatible reply, with the versions reported by the holder."""

    def __init__(
        self, problem: Problem, version: str | None, interface: int | None
    ) -> None:
        super().__init__(problem)
        self.version = version
        self.interface = interface


def _check_reply(
    holder_name: str, verb: str, status: int, reply: dict, payload: dict | str | None
) -> None:
    """Refuse another interface version and replies lacking what callers act on."""
    if verb in _VERSIONED:
        version = reply.get("interface")
        if type(version) is not int or version != INTERFACE_VERSION:
            observed = []
            package = reply.get("version")
            if isinstance(package, str):
                observed.append(f"TunnelHolder {package}")
            if type(version) is int:
                observed.append(f"interface {version}")
            reported = f" It reports {', '.join(observed)}." if observed else ""
            raise HolderVersionMismatch(
                Problem(
                    "holder-version",
                    f"Holder {holder_name!r} does not speak interface "
                    f"{INTERFACE_VERSION}.{reported}",
                    f"th holder provision {holder_name}",
                ),
                package if isinstance(package, str) else None,
                version if type(version) is int else None,
            )
    if verb == "request" and status == 0:
        request_id = reply.get("request")
        valid = isinstance(request_id, str) and _ID.fullmatch(request_id) is not None
    elif verb == "ready":
        valid = reply.get("ready") is (status == 0)
    elif verb == "report" and status == 0:
        expected = set(payload["sections"])
        if payload["context"] is not None:
            expected.add("context")
        valid = reply.keys() == expected
    else:
        valid = True
    if not valid:
        raise ActionFailed(
            Problem(
                "holder-reply",
                f"Holder {holder_name!r} returned an invalid reply for {verb}.",
            )
        )


def check_hello(
    config: Config,
    holder_name: str,
    *,
    read_only: bool = False,
    batch: bool = False,
    no_input: bool = False,
    timeout: float = 180,
    aliases: Sequence[RenderedAlias] | None = None,
    env: Mapping[str, str] = os.environ,
) -> dict:
    """Run hello in the foreground before making other holder calls."""
    status, reply = run_session(
        config,
        holder_name,
        "hello",
        read_only=read_only,
        batch=batch,
        no_input=no_input,
        timeout=timeout,
        aliases=aliases,
        env=env,
    )
    fix = f"th holder provision {holder_name}"
    if status == 127:
        raise ActionFailed(
            Problem(
                "holder-missing",
                f"TunnelHolder is missing on holder {holder_name!r}.",
                fix,
            )
        )
    if status != 0 or reply is None:
        raise ActionFailed(
            Problem(
                "holder-unreachable",
                f"Cannot ask holder {holder_name!r} (exit {status}).",
            )
        )
    return reply
