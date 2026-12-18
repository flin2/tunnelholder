"""Build the client archive and install it through a holder's SSH alias."""

from __future__ import annotations

import os
import re
import shlex
from contextlib import contextmanager
from importlib.resources import files
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
from zipfile import ZipFile, ZipInfo

from .. import __version__, paths, run
from ..config.schema import OPENCONNECT_KINDS, VPN_KINDS
from ..errors import ActionFailed, Problem
from .interface import HolderVersionMismatch, check_hello, ssh_options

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
_CHRONY_PROVISION = "sudo -n /bin/sh -eu -s"

_TUN_MODULES = "/etc/modules-load.d/tunnelholder-tun.conf"
_TUN_UNUSABLE = 42
_TUN_PROBE = shlex.join(
    [
        "python3",
        "-I",
        "-c",
        f"""\
import os, stat, sys

path = "/dev/net/tun"
try:
    info = os.stat(path)
    if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(10, 200):
        sys.exit({_TUN_UNUSABLE})
    os.close(os.open(path, os.O_RDWR | os.O_NONBLOCK))
except OSError:
    sys.exit({_TUN_UNUSABLE})
""",
    ]
)
# The Alpine modules service reads /etc/modules-load.d at boot.
_TUN_ENABLE = " ".join(
    (
        "set -eu;",
        f"probe_tun() {{ {_TUN_PROBE}; }};",
        "sudo -n rc-update add modules boot;",
        "probe_tun || {",
        f'code=$?; [ "$code" -eq {_TUN_UNUSABLE} ] || exit "$code";',
        "sudo -n modprobe tun; probe_tun;",
        "}",
    )
)

_MAIN = "from tunnelholder.cli import main\nraise SystemExit(main())\n"
_INTERPRETER = b"#!/usr/bin/env python3\n"

# A dot preserves trailing newlines inside each captured field.
# Each record contains source, path and version output, all NUL-terminated.
_PYTHON_PROBE = " ".join(
    (
        r'newline=$(printf "\n."); newline=${newline%.};',
        "probe() {",
        '[ -f "$2" ] && [ -x "$2" ] || return 0;',
        'version=$("$2" --version 2>&1 && printf .) || return 0;',
        r'printf "%s\000%s\000%s\000" "$1" "$2" "${version%.}";',
        "};",
        "probe_path() {",
        'path=$(command -v "$2" && printf .) || return 0;',
        'path=${path%"$newline".};',
        'case "$path" in /*) ;; *) path=$PWD/$path ;; esac;',
        'probe "$1" "$path";',
        "};",
        "probe_path env python3;",
        "for name in python3.14 python3.13 python3.12 python3.11; do",
        'probe_path path "$name";',
        'probe path "$HOME/.local/bin/$name";',
        "done;",
        'probe path "$HOME/.local/bin/python3"',
    )
)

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


# Supply the boot entry in the guest shell so an SSH EOF cannot empty it.
_TUN_INSTALL = "{ " + _file_install(_TUN_MODULES, "644") + "; } <<'EOF'\ntun\nEOF"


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
def build_archive(
    env: Mapping[str, str] = os.environ, *, first_line: bytes = _INTERPRETER
) -> Iterator[Path]:
    """Build an executable zipapp with stable ordering and metadata."""
    base = env.get("TMPDIR")
    if paths.test_enabled(env):
        home = paths._home(env)
        base = paths._inside_home(Path(base) if base else home, home)
    with TemporaryDirectory(dir=base) as directory:
        archive = Path(directory) / "tunnelholder"
        with BytesIO() as contents, archive.open("wb") as stream:
            # Write ZIP offsets relative to the ZIP data so only the shebang varies.
            with ZipFile(contents, "w") as package:
                # ZipInfo defaults to a fixed timestamp and uncompressed entries.
                package.writestr(ZipInfo("__main__.py"), _MAIN)
                _add_resources(package, files("tunnelholder"), "tunnelholder")
            stream.write(first_line)
            stream.write(contents.getvalue())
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


def _tun_problem(name: str, fix: str) -> Problem:
    return Problem(
        "holder-tun",
        f"Lima holder {name!r} has no usable /dev/net/tun for VPNs.",
        fix,
    )


def require_lima_tun(
    config: Config, name: str, env: Mapping[str, str], *, no_input: bool
) -> None:
    """Verify the guest can open its TUN device before collecting VPN credentials."""
    target, options = ssh_options(
        config, name, read_only=True, batch=True, no_input=no_input, env=env
    )
    # A shared master could request confirmation on its own terminal.
    result = _remote(target, ["-S", "none", *options], _TUN_PROBE, env, timeout=20)
    if result.returncode == _TUN_UNUSABLE:
        fix = f"Run th holder provision {name} on the client."
        if not any(
            config.tunnels[tunnel].kind in VPN_KINDS
            for tunnel in config.tunnels_expected_on(name)
        ):
            fix = (
                "First configure a destination with the VPN's tunnel name and "
                f"{name!r} in its routes. {fix}"
            )
        raise ActionFailed(_tun_problem(name, fix))
    if result.returncode:
        detail = (
            "Management SSH failed"
            if result.returncode == 255
            else f"The guest probe exited with code {result.returncode}"
        )
        raise ActionFailed(
            Problem(
                "holder-tun-check",
                f"Could not check /dev/net/tun on Lima holder {name!r}. {detail}.",
                f"Check the holder with th holder status {name}.",
            )
        )


def _prepare_lima_tun(
    name: str, target: str, options: list[str], env: Mapping[str, str]
) -> None:
    result = _remote(target, options, _TUN_INSTALL, env)
    _require_success(result, name, f"install {_TUN_MODULES}")
    result = _remote(target, options, _TUN_ENABLE, env)
    if result.returncode == _TUN_UNUSABLE:
        fix = (
            "Check that the guest kernel supports TUN and the guest user can open "
            f"/dev/net/tun, then run th holder provision {name} again."
        )
        raise ActionFailed(_tun_problem(name, fix))
    _require_success(result, name, "prepare /dev/net/tun")


def _python_first_line(result: CompletedProcess, name: str) -> bytes:
    if result.returncode == 255:
        _require_success(result, name, "check Python")
    fields = result.stdout.split(b"\0")
    if result.returncode == 0 and fields[-1] == b"" and len(fields) % 3 == 1:
        for offset in range(0, len(fields) - 1, 3):
            source, path, output = fields[offset : offset + 3]
            version = re.fullmatch(
                rb"Python (\d{1,9})\.(\d{1,9})(?:\.[!-~]+)?\n?", output
            )
            if not version or (int(version[1]), int(version[2])) < (3, 11):
                continue
            if source == b"env":
                return _INTERPRETER
            if source == b"path" and re.fullmatch(rb"/[A-Za-z0-9._/+-]{0,126}", path):
                return b"#!" + path + b"\n"
    raise ActionFailed(
        Problem(
            "holder-python",
            f"Holder {name!r} requires Python 3.11 or newer as python3.",
            "On Debian 12, run sudo apt install python3.11. "
            "Make Python 3.11 or newer available as python3 on the holder. "
            "Or install one under the home directory, for example with "
            "uv python install 3.12, which puts python3.12 in ~/.local/bin.",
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
        first_line = _INTERPRETER
        if holder.kind == "ssh":
            first_line = _python_first_line(
                _remote(target, options, _PYTHON_PROBE, env), name
            )
        try:
            with build_archive(env, first_line=first_line) as archive:
                data = archive.read_bytes()
        except OSError as error:
            raise ActionFailed(
                Problem(
                    "holder-archive", f"Could not build the holder archive. {error}"
                )
            ) from error

        if holder.kind == "lima":
            guest = files("tunnelholder.guest")
            chrony = guest.joinpath("chrony.sh").read_bytes()
            result = _remote(target, options, _CHRONY_PROVISION, env, chrony)
            _require_success(result, name, "configure chrony")
            kinds = {
                config.tunnels[tunnel].kind
                for tunnel in config.tunnels_expected_on(name)
            }
            packages = []
            if kinds.intersection(OPENCONNECT_KINDS):
                packages.extend(("openconnect", "vpn-slice", "bind-tools"))
            if "openvpn" in kinds:
                packages.append("openvpn")
            if packages:
                result = _remote(
                    target, options, "sudo -n apk add " + " ".join(packages), env
                )
                _require_success(result, name, "install VPN packages")
                _prepare_lima_tun(name, target, options, env)
            rules = guest.joinpath("firewall.nft").read_bytes()
            result = _remote(target, options, _FIREWALL_INSTALL, env, rules)
            _require_success(result, name, "install the firewall")
            _install_tailscale(config, name, target, options, env)
            if holder.network == "vz-nat":
                # The operator enables the service after adding a bridge.
                for resource, path in (
                    ("bridge.py", "/usr/local/sbin/tunnelholder-bridge"),
                    ("bridge.openrc", "/etc/init.d/tunnelholder-bridge"),
                ):
                    content = guest.joinpath(resource).read_bytes()
                    result = _remote(
                        target, options, _file_install(path, "755"), env, content
                    )
                    _require_success(result, name, f"install {path}")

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
    """Provision a holder with a different package or interface version."""
    try:
        reply = check_hello(config, name, env=env)
    except HolderVersionMismatch as error:
        if error.interface is None:
            raise
        provision_holder(config, name, env)
        return True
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
