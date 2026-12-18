"""Render a self-contained Lima definition from validated configuration."""

import json
import os
import pwd
import re
import sys
from importlib.resources import files
from textwrap import dedent, indent

from ..config import Config, schema
from ..errors import ConfigError, Problem

_SYSTEM_PROVISION = r"""
    #!/bin/sh
    set -eu
    cloud_config=/etc/cloud/cloud.cfg.d
    mkdir -p "$cloud_config"
    printf 'ssh_deletekeys: false\n' > "$cloud_config/99-tunnelholder-hostkeys.cfg"
    if ! apk info -e ca-certificates curl jq nftables python3 >/dev/null; then
        apk add --no-cache ca-certificates curl jq nftables python3
    fi
    rc-update add tunnelholder-firewall boot
    rc-service tunnelholder-firewall status >/dev/null 2>&1 ||
        rc-service tunnelholder-firewall start
"""

_VZ_NAT_PROVISION = r"""
    if ! grep -qx 'interface lima0' /etc/dhcpcd.conf; then
        printf '\ninterface lima0\n    metric 100\n' >> /etc/dhcpcd.conf
    fi
"""

# Lima's guest user rule (pkg/osutil/user.go, v2.1.2): other login names become lima.
_LIMA_USER = re.compile(r"[a-z_][a-z0-9_-]*")


def _login_name() -> str:
    return pwd.getpwuid(os.getuid()).pw_name


def lima_user() -> str:
    """Return the user Lima creates in a guest for the current login name."""
    login = _login_name()
    return login if _LIMA_USER.fullmatch(login) and login != "admin" else "lima"


def render_lima(
    config: Config, name: str, *, client_platform: str = sys.platform
) -> str:
    """Return the complete Lima YAML for a configured Lima holder."""
    holder = config.holders.get(name)
    if holder is None:
        raise ConfigError(Problem(schema.MISSING_HOLDER, f"Unknown holder {name!r}."))
    if holder.kind != "lima":
        raise ConfigError(
            Problem(schema.INVALID_VALUE, f"Holder {name!r} is not Lima.")
        )

    vz_nat = holder.network == "vz-nat"
    if vz_nat and client_platform != "darwin":
        raise ConfigError(
            Problem(
                schema.INVALID_VALUE,
                f'holder.{name}.network = "vz-nat" requires a macOS client.',
                'Set network = "user" on this client.',
            )
        )

    vm_type = 'vmType: "vz"\n' if client_platform == "darwin" else ""
    networks = "\n  - vzNAT: true" if vz_nat else " []"
    header = dedent("""\
        minimumLimaVersion: "2.1.2"
        base:
          - "template:_images/alpine-3.23"
        """)
    header += vm_type + dedent(f"""\
        cpus: {holder.cpus}
        memory: {json.dumps(holder.memory)}
        disk: {json.dumps(holder.disk)}
        plain: true
        propagateProxyEnv: false
        user:
          name: {json.dumps(lima_user())}
        mounts: []
        containerd:
          system: false
          user: false
        ssh:
          localPort: {holder.ssh_port}
          overVsock: false
          loadDotSSHPubKeys: false
          forwardAgent: false
        """)
    header += f"networks:{networks}\nprovision:\n"

    resources = files(__package__)
    # Retain rules installed by a later holder provision across guest restarts.
    provision = [
        _data_file(
            "/etc/nftables.d/tunnelholder.nft",
            "644",
            resources.joinpath("firewall.nft").read_text(encoding="utf-8"),
            overwrite=False,
        ),
        _data_file(
            "/etc/init.d/tunnelholder-firewall",
            "755",
            resources.joinpath("firewall.openrc").read_text(encoding="utf-8"),
        ),
    ]
    # Tailscale is installed by holder provision, so a tailnet added later reaches it.
    script = dedent(_SYSTEM_PROVISION).lstrip("\n")
    if vz_nat:
        script += dedent(_VZ_NAT_PROVISION)
    script += "\n" + resources.joinpath("chrony.sh").read_text(encoding="utf-8")
    provision.append("  - mode: system\n    script: |\n" + indent(script, " " * 6))
    return header + "".join(provision)


def _data_file(
    path: str, permissions: str, content: str, *, overwrite: bool = True
) -> str:
    entry = f'  - mode: data\n    path: "{path}"\n    permissions: "{permissions}"\n'
    if not overwrite:
        entry += "    overwrite: false\n"
    return entry + "    content: |\n" + indent(content, " " * 6)
