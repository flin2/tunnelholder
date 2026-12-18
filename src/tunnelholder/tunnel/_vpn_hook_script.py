"""Inline OpenConnect system callback, executable with the standard library alone."""

import json
import os
import stat
import subprocess
import sys
from ipaddress import IPv4Address, ip_address

MAX_READY = 1024
MAX_SERVERS = 32
_OPEN_EXISTING = os.O_NOFOLLOW | os.O_NONBLOCK
REASONS = {"pre-init", "connect", "attempt-reconnect", "reconnect", "disconnect"}


def file_identity(info):
    return f"{info.st_dev}:{info.st_ino}:{info.st_uid}"


def private_file(info):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and (stat.S_IMODE(info.st_mode) == 0o600)
    )


def gateway_address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError
    return str(ip_address(value))


def server_addresses(values):
    if len(values) > MAX_SERVERS or any(not isinstance(v, str) for v in values):
        raise ValueError
    return tuple(dict.fromkeys(str(IPv4Address(value)) for value in values))


def _write(path, identity, data, *, publish=False):
    flags = _OPEN_EXISTING | os.O_WRONLY
    if not publish:
        flags |= os.O_APPEND
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        current = file_identity(info)
        if publish:
            # The timestamp also rejects an inode recycled after launch.
            current += f":{info.st_ctime_ns}"
        if not private_file(info) or current != identity or (publish and info.st_size):
            raise OSError
        if os.write(fd, data) != len(data):
            raise OSError
    finally:
        os.close(fd)


def _execute(argv, env, timeout):
    # vpn-slice can print raw environment values when parsing fails.
    try:
        return (
            subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                env=env,
                timeout=timeout,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _ip(ip, *args):
    return subprocess.run(
        [ip, *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=3,
        env={**os.environ, "LC_ALL": "C"},
        text=True,
    ).stdout


def _gateway_available(ip, gateway, device, prefixes, other_interfaces):
    # vpn-slice replaces a host route on connect and deletes it on disconnect.
    address = ip_address(gateway)
    family = f"-{address.version}"
    try:
        prefix = f"{gateway}/{address.max_prefixlen}"
        if _ip(ip, family, "route", "show", prefix).strip():
            return False
        family_args = ("-6",) if address.version == 6 else ()
        route = _ip(ip, *family_args, "route", "get", gateway).split()
        current = route[route.index("dev") + 1]
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return False
    return current not in ("lo", device, *other_interfaces) and not current.startswith(
        tuple(json.loads(prefixes))
    )


def _alias(ip, device):
    for line in _ip(ip, "link", "show", "dev", device).splitlines():
        if line.strip().startswith("alias "):
            return line.strip().removeprefix("alias ")
    return ""


def _run(
    device,
    slicer,
    ready,
    identity,
    log,
    log_identity,
    source,
    hosts,
    token,
    ip,
    prefixes,
    *others,
):
    def report(message):
        data = f"{message}\n".encode("ascii")
        try:
            _write(log, log_identity, data)
        except OSError:
            sys.stderr.write(data.decode("ascii"))

    def finish(value):
        data = json.dumps(value).encode("ascii") + b"\n"
        try:
            _write(ready, identity, data, publish=True)
        except OSError:
            report("Could not report VPN setup to the holder.")
            return 1
        return int(isinstance(value, str))

    reason = os.environ.get("reason")
    if reason not in REASONS:
        report("Unexpected OpenConnect callback reason.")
        return 1
    actual = os.environ.get("TUNDEV", device if reason == "pre-init" else None)
    if actual != device:
        report("OpenConnect callback received the wrong interface.")
        return finish("device") if reason == "connect" else 1

    env = {**os.environ, "TUNDEV": device}
    dns = env.pop("INTERNAL_IP4_DNS", "")
    env.pop("INTERNAL_IP6_DNS", None)
    command = [
        slicer,
        "-v",
        "--no-fork",
        "--no-ns-hosts",
        "--no-host-names",
        "--name",
        f"tunnelholder-{token}",
    ]
    if reason == "connect":
        try:
            gateway = gateway_address(env.get("VPNGATEWAY"))
        except ValueError:
            return finish("metadata")
        if not _gateway_available(ip, gateway, device, prefixes, others):
            return finish("gateway-route")
        # The fresh link outlives the readiness file. Mark it for disconnect.
        try:
            if _alias(ip, device):
                return finish("link")
            marker = f"tunnelholder-{token}:{gateway}"
            _ip(ip, "link", "set", "dev", device, "alias", marker)
        except (OSError, subprocess.SubprocessError, ValueError):
            return finish("link")
    removed = True
    if reason == "disconnect":
        removed = _execute(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                source,
                "disconnect",
                hosts,
                token,
            ],
            {"LC_ALL": "C"},
            timeout=10,
        )
        if not removed:
            report("Could not remove this launch's temporary VPN host entries.")

        try:
            marker = _alias(ip, device)
            prefix = f"tunnelholder-{token}:"
            if not marker.startswith(prefix):
                return int(not removed)
            env["VPNGATEWAY"] = gateway_address(marker.removeprefix(prefix))
            _ip(ip, "link", "set", "dev", device, "alias", "")
        except (OSError, subprocess.SubprocessError, ValueError):
            report("Could not verify VPN gateway ownership at disconnect.")
            return 1

    configured = _execute(command, env, timeout=30)
    if not configured:
        report("vpn-slice failed during the OpenConnect callback.")
        return finish("slicer") if reason == "connect" else 1
    if reason != "connect":
        return int(not removed)

    try:
        if len(dns) > MAX_READY:
            raise ValueError
        servers = server_addresses(dns.split())
    except ValueError:
        return finish("metadata")
    if not servers:
        return finish("no-servers")
    return finish([gateway, servers])


if __name__ == "__main__":
    raise SystemExit(_run(*sys.argv[1:]))
