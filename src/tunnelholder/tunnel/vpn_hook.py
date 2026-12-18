"""Prepare the system OpenConnect callback for VPN-only names."""

import json
import os
import secrets
import shlex
import subprocess
import sys
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from tempfile import mkstemp

from .. import names, paths
from ..errors import ActionFailed, Problem, TestIsolation
from . import _vpn_hook_script as script
from . import vpn_hosts

_PROBLEMS = {
    "device": Problem("start-failed", "The VPN setup reported the wrong interface."),
    "link": Problem(
        "start-failed", "Cannot mark the VPN interface for gateway cleanup."
    ),
    "gateway-route": Problem(
        "route-conflict",
        "Cannot safely install the VPN gateway route. Check for an existing host "
        "route or a route through another VPN.",
    ),
    "slicer": Problem(
        "start-failed", "vpn-slice failed to configure the VPN interface."
    ),
    "no-servers": Problem("host-unresolved", "The VPN advertised no IPv4 DNS servers."),
    "metadata": Problem(
        "host-unresolved", "The VPN reported an invalid gateway or IPv4 DNS server."
    ),
}
_INVALID = Problem("start-failed", "Invalid readiness message from the VPN setup.")
_CHANNEL = Problem("start-failed", "Cannot access the VPN setup readiness file.")


def hosts_path(env: Mapping[str, str]) -> Path:
    """Return the system hosts file or its equivalent in a marked test home."""
    host_file = Path("/etc/hosts")
    if not paths.test_enabled(env):
        return host_file
    paths.check_test_isolation(env)
    home = paths._home(env).resolve()
    if home == Path("/"):
        raise TestIsolation(
            Problem("test-isolation", "Test HOME cannot be the filesystem root.")
        )
    return paths._inside_home(home / "etc" / "hosts", home)


def _check_hosts_format(path: Path) -> None:
    # Even with no names, vpn-slice rewrites the hosts file in text mode at disconnect.
    try:
        with vpn_hosts._locked(path) as fd:
            data = vpn_hosts._read(fd)
    except (OSError, vpn_hosts._HostsError) as error:
        raise ActionFailed(Problem("hosts-file", f"Cannot read {path}.")) from error
    try:
        if "\r" in data.decode("utf-8"):
            raise ValueError
    except ValueError:
        raise ActionFailed(
            Problem(
                "hosts-file",
                "VPN DNS fallback requires a UTF-8 hosts file with LF line endings "
                "because vpn-slice rewrites it at disconnect.",
            )
        ) from None


def _source(filename: str) -> str:
    return files(__package__).joinpath(filename).read_text(encoding="utf-8")


def _python(env: Mapping[str, str]) -> str:
    executable = "/usr/bin/python3"
    if not paths.test_enabled(env) and os.access(executable, os.X_OK):
        try:
            probe = subprocess.run(
                [
                    executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "import sys; sys.exit(sys.version_info < (3, 11))",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                env={},
                timeout=3,
            )
            if probe.returncode == 0:
                return executable
        except (OSError, subprocess.TimeoutExpired):
            pass
    return os.path.abspath(sys.executable)


def _python_command(env: Mapping[str, str], filename: str) -> list[str]:
    return [_python(env), "-I", "-S", "-B", "-c", _source(filename)]


def hosts_command(env: Mapping[str, str], action: str, *identities: str) -> list[str]:
    """Build the isolated Python command for managing temporary host entries."""
    host_file = hosts_path(env)
    return [*_python_command(env, "vpn_hosts.py"), action, str(host_file), *identities]


@dataclass(frozen=True)
class _Hook:
    token: str
    script: str
    _fd: int

    def read(self) -> tuple[str, tuple[str, ...]] | None:
        """Read a complete, bounded message without waiting for the callback."""
        try:
            data = os.pread(self._fd, script.MAX_READY + 1, 0)
        except OSError as error:
            raise ActionFailed(_CHANNEL) from error
        if not data:
            return None
        if len(data) > script.MAX_READY or not data.endswith(b"\n"):
            raise ActionFailed(_INVALID)
        try:
            value = json.loads(data.decode("ascii"))
            if isinstance(value, str) and value in _PROBLEMS:
                raise ActionFailed(_PROBLEMS[value])
            if not isinstance(value, list) or len(value) != 2:
                raise ValueError
            gateway, servers = value
            if not isinstance(servers, list) or not servers:
                raise ValueError
            return script.gateway_address(gateway), script.server_addresses(servers)
        except (TypeError, ValueError, RecursionError) as error:
            raise ActionFailed(_INVALID) from error


@contextmanager
def setup(
    device: str,
    slicer: Path,
    log: Path,
    directory: Path,
    env: Mapping[str, str],
    *,
    other_interfaces: Collection[str] = (),
) -> Iterator[_Hook]:
    """Prepare a private readiness file and a self-contained OpenConnect script."""
    if names.interface_problems(device):
        raise ActionFailed(
            Problem("interface-name", "Invalid interface for VPN setup.")
        )
    # Use the same protected interfaces and test program checks as the holder.
    from .openconnect import _TUNNEL_PREFIXES, _program

    token = secrets.token_hex(16)
    host_file = hosts_path(env)
    _check_hosts_format(host_file)
    ip = str(_program("ip", env)) if paths.test_enabled(env) else "ip"
    command = _python_command(env, "_vpn_hook_script.py")
    hosts_source = _source("vpn_hosts.py")
    log = log.absolute()
    try:
        log_info = log.lstat()
        if log_info.st_uid != os.getuid() or not script.private_file(log_info):
            raise OSError
    except OSError as error:
        raise ActionFailed(
            Problem("tunnel-log", "Cannot use the private VPN log.")
        ) from error
    try:
        fd, ready = mkstemp(prefix=".vpn-dns-", dir=directory.absolute())
    except OSError as error:
        raise ActionFailed(_CHANNEL) from error
    try:
        try:
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
        except OSError as error:
            raise ActionFailed(_CHANNEL) from error
        argv = [
            "exec",
            *command,
            device,
            str(slicer.absolute()),
            ready,
            f"{script.file_identity(info)}:{info.st_ctime_ns}",
            str(log),
            script.file_identity(log_info),
            hosts_source,
            str(host_file),
            token,
            ip,
            json.dumps(_TUNNEL_PREFIXES),
            *sorted(other_interfaces),
        ]
        yield _Hook(token, shlex.join(argv), fd)
    finally:
        try:
            Path(ready).unlink(missing_ok=True)
        finally:
            os.close(fd)
