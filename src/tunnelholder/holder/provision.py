"""Build the client archive and install it through a holder's SSH alias."""

from __future__ import annotations

import os
import re
import shlex
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
from zipfile import ZipFile, ZipInfo

from .. import __version__, paths, run
from ..config.schema import VPN_KINDS
from ..errors import ActionFailed, Problem
from .interface import check_hello, ssh_options

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from importlib.resources.abc import Traversable
    from subprocess import CompletedProcess

    from ..config import Config

# The updater's three fetches (listing, archive, checksum) each allow four attempts of
# at most 180 s (curl's --max-time with --retry 3) and retry waits of 1, 2 and 4 s:
# 3 * (4 * 180 + 7) = 2181 s. Its service stop, start and rollback start get 60 s
# each (180 s), and checking and copying the binaries a 60-second margin: 2421 s.
UPDATER_TIMEOUT = 3 * (4 * 180 + 1 + 2 + 4) + 3 * 60 + 60
_UPDATER = "/usr/local/sbin/tunnelholder-tailscale-update"

_MAIN = "from tunnelholder.cli import main\nraise SystemExit(main())\n"
_INTERPRETER = b"#!/usr/bin/env python3\n"

# An empty or partial upload must not replace a working copy.
_CHECK_VERSION = (
    f'version=$("$archive" --version); [ "$version" = "tunnelholder {__version__}" ];'
)

# The login shell sees one quoted line before execing the POSIX shell.
_SSH_INSTALL = " ".join(
    (
        "set -eu;",
        'target="$HOME/.local/bin/tunnelholder";',
        'mkdir -p "${target%/*}";',
        'archive=$(mktemp "${target}.XXXXXXXX");',
        'cleanup() { rm -f "$archive"; };',
        "abort() { exit 1; }; trap cleanup EXIT; trap abort HUP INT TERM;",
        'cat > "$archive"; chmod 755 "$archive";',
        _CHECK_VERSION,
        '[ ! -d "$target" ]; mv -f "$archive" "$target"',
    )
)
_LIMA_INSTALL = " ".join(
    (
        "set -eu;",
        "target=/usr/local/bin/tunnelholder;",
        'sudo -n mkdir -p "${target%/*}";',
        'stage=$(sudo -n mktemp -d "${target}.XXXXXXXX");',
        'cleanup() { sudo -n rm -rf "$stage"; };',
        "abort() { exit 1; }; trap cleanup EXIT; trap abort HUP INT TERM;",
        'archive="$stage/archive";',
        'sudo -n tee "$archive" > /dev/null;',
        'sudo -n chmod 755 "$archive"; sudo -n chmod 711 "$stage";',
        _CHECK_VERSION,
        'sudo -n install -m 755 "$archive" "$stage/tunnelholder";',
        '[ ! -d "$target" ]; sudo -n mv -f "$stage/tunnelholder" "$target"',
    )
)
_FIREWALL_INSTALL = " ".join(
    (
        "set -eu;",
        "target=/etc/nftables.d/tunnelholder.nft;",
        # A named template keeps the stage in $TMPDIR on every mktemp.
        'stage=$(mktemp -d "${TMPDIR:-/tmp}/tunnelholder.XXXXXXXX");',
        'rules="$stage/tunnelholder.nft"; staged=;',
        'cleanup() { rm -rf "$stage"; [ -z "$staged" ] || sudo -n rm -f "$staged"; };',
        "abort() { exit 1; }; trap cleanup EXIT; trap abort HUP INT TERM;",
        'cat > "$rules";',
        'sudo -n nft -c -f "$rules";',
        # A failed write leaves the live file whole; the rename replaces it at once.
        'staged=$(sudo -n mktemp "${target}.XXXXXXXX");',
        'sudo -n install -m 644 "$rules" "$staged";',
        'sudo -n mv -f "$staged" "$target"; staged=;',
        "if sudo -n rc-service tunnelholder-firewall status > /dev/null 2>&1;",
        'then sudo -n nft -f "$target";',
        "else sudo -n rc-service tunnelholder-firewall start; fi;",
        "sudo -n rc-update add tunnelholder-firewall boot",
    )
)

# Tailscale is installed once; later versions come from the updater in holder update.
_TAILSCALE_ENABLE = " ".join(
    (
        "set -eu;",
        "if [ ! -x /usr/local/lib/tailscale/current/tailscale ];",
        f"then sudo -n {_UPDATER} --install-only; fi;",
        "sudo -n rc-update add tailscale default",
    )
)


def _file_install(target: str, mode: str) -> str:
    """Replace a guest file with standard input at once, as for the firewall."""
    return " ".join(
        (
            f"set -eu; target={shlex.quote(target)}; staged=;",
            'cleanup() { [ -z "$staged" ] || sudo -n rm -f "$staged"; };',
            "abort() { exit 1; }; trap cleanup EXIT; trap abort HUP INT TERM;",
            'sudo -n mkdir -p "${target%/*}";',
            'staged=$(sudo -n mktemp "${target}.XXXXXXXX");',
            'sudo -n tee "$staged" > /dev/null;',
            f'sudo -n chmod {mode} "$staged";',
            'sudo -n mv -f "$staged" "$target"; staged=',
        )
    )


def _add_resources(archive: ZipFile, directory: Traversable, prefix: str) -> None:
    for entry in sorted(directory.iterdir(), key=lambda item: item.name):
        if entry.name in {"__pycache__", "_archive", "archive", "_dev", "dev"}:
            continue
        name = f"{prefix}/{entry.name}"
        if entry.is_dir():
            _add_resources(archive, entry, name)
        elif entry.is_file() and not entry.name.endswith((".pyc", ".pyo")):
            archive.writestr(ZipInfo(name), entry.read_bytes())


@contextmanager
def build_archive(env: Mapping[str, str] = os.environ) -> Iterator[Path]:
    """Build an executable zipapp with stable ordering and metadata."""
    base = env.get("TMPDIR")
    if paths.test_enabled(env):
        home = paths._home(env)
        base = paths._inside_home(Path(base) if base else home, home)
    with TemporaryDirectory(dir=base) as directory:
        archive = Path(directory) / "tunnelholder"
        with archive.open("wb") as stream:
            stream.write(_INTERPRETER)
            # ZipInfo's default timestamp is fixed. Store entries without compression.
            with ZipFile(stream, "w") as package:
                package.writestr(ZipInfo("__main__.py"), _MAIN)
                _add_resources(package, files("tunnelholder"), "tunnelholder")
        archive.chmod(0o700)
        yield archive


def _remote(
    target: str,
    options: list[str],
    command: str,
    env: Mapping[str, str],
    data: bytes | None = None,
    *,
    timeout: float = 180,
) -> CompletedProcess:
    flags = ["-T", "-n"] if data is None else ["-T"]
    remote = shlex.join(["exec", "/bin/sh", "-c", command])
    argv, _ = run.ssh_command([*flags, *options, "--", target, remote], env)
    return run.run(argv, timeout=timeout, env=env, input=data, text=False, check=False)


def _require_success(result: CompletedProcess, name: str, action: str) -> None:
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        message = f"Could not {action} on holder {name!r} (exit {result.returncode})."
        raise ActionFailed(
            Problem("holder-provision", f"{message} {detail}" if detail else message)
        )


def _require_python(result: CompletedProcess, name: str) -> None:
    if result.returncode == 255:
        _require_success(result, name, "check Python")
    version = re.fullmatch(rb"Python (\d+)\.(\d+)(?:\.\S+)?", result.stdout.strip())
    if result.returncode or not version or (int(version[1]), int(version[2])) < (3, 11):
        raise ActionFailed(
            Problem(
                "holder-python",
                f"Holder {name!r} requires Python 3.11 or newer as python3.",
                "On Debian 12, run sudo apt install python3.11. "
                "Make Python 3.11 or newer available as python3 on the holder.",
            )
        )


def _install_tailscale(
    config: Config, name: str, target: str, options: list[str], env: Mapping[str, str]
) -> None:
    """Install the service and updater for a tailnet expected in a Lima guest."""
    port = next(
        (
            config.tunnels[tunnel].udp_port
            for tunnel in config.tunnels_expected_on(name)
            if config.tunnels[tunnel].kind == "tailscale"
        ),
        None,
    )
    if port is None:
        return
    guest = files("tunnelholder.guest")
    service = guest.joinpath("tailscale.openrc").read_text(encoding="utf-8")
    for path, content in (
        ("/etc/init.d/tailscale", service.replace("@UDP_PORT@", str(port)).encode()),
        (_UPDATER, guest.joinpath("tailscale-update").read_bytes()),
    ):
        result = _remote(target, options, _file_install(path, "755"), env, content)
        _require_success(result, name, f"install {path}")
    result = _remote(target, options, _TAILSCALE_ENABLE, env, timeout=UPDATER_TIMEOUT)
    _require_success(result, name, "install Tailscale")


def provision_holder(config: Config, name: str, env: Mapping[str, str]) -> None:
    """Install the package and verify the holder's interface in a fresh session."""
    holder = config.holders[name]
    if holder.kind != "local":
        target, options = ssh_options(config, name, env=env)
        if holder.kind == "ssh":
            _require_python(_remote(target, options, "python3 --version", env), name)
        try:
            with build_archive(env) as archive:
                data = archive.read_bytes()
        except OSError as error:
            raise ActionFailed(
                Problem(
                    "holder-archive", f"Could not build the holder archive. {error}"
                )
            ) from error

        if holder.kind == "lima":
            if any(
                config.tunnels[tunnel].kind in VPN_KINDS
                for tunnel in config.tunnels_expected_on(name)
            ):
                command = "sudo -n apk add openconnect vpn-slice bind-tools"
                result = _remote(target, options, command, env)
                _require_success(result, name, "install VPN packages")
            rules = files("tunnelholder.guest").joinpath("firewall.nft").read_bytes()
            result = _remote(target, options, _FIREWALL_INSTALL, env, rules)
            _require_success(result, name, "install the firewall")
            _install_tailscale(config, name, target, options, env)

        install = _LIMA_INSTALL if holder.kind == "lima" else _SSH_INSTALL
        result = _remote(target, options, install, env, data)
        _require_success(result, name, "install TunnelHolder")
    reply = check_hello(config, name, env=env)
    if reply.get("version") != __version__:
        raise ActionFailed(
            Problem(
                "holder-package-version",
                f"Holder {name!r} did not report TunnelHolder {__version__}.",
                "Check which tunnelholder executable the holder runs.",
            )
        )


def update_holder(config: Config, name: str, env: Mapping[str, str]) -> bool:
    """Provision a holder with a different package version."""
    reply = check_hello(config, name, env=env)
    version = reply.get("version")
    if not isinstance(version, str) or not version:
        raise ActionFailed(
            Problem(
                "holder-reply", f"Holder {name!r} did not report a package version."
            )
        )
    if version == __version__:
        # A tailnet added later, or one not yet installed, still gets installed.
        if config.holders[name].kind == "lima":
            target, options = ssh_options(config, name, env=env)
            _install_tailscale(config, name, target, options, env)
        return False
    provision_holder(config, name, env)
    return True
