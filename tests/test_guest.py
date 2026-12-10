import shutil
import subprocess
from dataclasses import replace
from importlib.resources import files
from pathlib import Path

import pytest

from tunnelholder import guest
from tunnelholder.config import load_config
from tunnelholder.errors import ConfigError
from tunnelholder.guest import render_lima
from tunnelholder.ssh.render import render

TESTS = Path(__file__).resolve().parent
EXAMPLE = TESTS.parent / "examples" / "config.toml"
GOLDEN = TESTS / "data" / "lima-vm.yaml"
GUEST = files("tunnelholder.guest")


@pytest.fixture
def config(th_env, monkeypatch):
    env, home = th_env
    # The golden definition names the guest user of the login name alice.
    monkeypatch.setattr(guest, "_login_name", lambda: "alice")
    return load_config(shutil.copyfile(EXAMPLE, home / "config.toml"), env)


def test_example_is_byte_identical(config):
    expected = GOLDEN.read_bytes()
    for _ in range(2):
        assert render_lima(config, "vm", client_platform="darwin").encode() == expected


def test_linux_uses_limas_default_vm_type(config):
    expected = GOLDEN.read_bytes().replace(b'vmType: "vz"\n', b"")
    assert render_lima(config, "vm", client_platform="linux").encode() == expected


@pytest.mark.parametrize(
    ("field", "value", "line"),
    [
        ("cpus", 3, "cpus: 3"),
        ("memory", "1536MiB", 'memory: "1536MiB"'),
        ("disk", "8GiB", 'disk: "8GiB"'),
        ("ssh_port", 2266, "  localPort: 2266"),
    ],
)
def test_renders_holder_settings(config, field, value, line):
    vm = replace(config.holders["vm"], **{field: value})
    config = replace(config, holders={**config.holders, "vm": vm})
    assert line in render_lima(config, "vm", client_platform="darwin").splitlines()


def test_renders_vz_nat_on_macos(config):
    vm = replace(config.holders["vm"], network="vz-nat")
    config = replace(config, holders={**config.holders, "vm": vm})
    rendered = render_lima(config, "vm", client_platform="darwin")
    assert "\nnetworks:\n  - vzNAT: true\nprovision:\n" in rendered
    assert r"interface lima0\n    metric 100\n' >> /etc/dhcpcd.conf" in rendered


def test_rejects_vz_nat_on_linux(config):
    vm = replace(config.holders["vm"], network="vz-nat")
    config = replace(config, holders={**config.holders, "vm": vm})
    with pytest.raises(ConfigError, match="requires a macOS client") as caught:
        render_lima(config, "vm", client_platform="linux")
    assert caught.value.exit_code == 2


def test_definition_leaves_tailscale_to_provision(config):
    # The example expects its tailnet on vm; provision installs it (H3.3).
    assert "tailnet" in config.tunnels_expected_on("vm")
    rendered = render_lima(config, "vm", client_platform="darwin")
    assert "/etc/init.d/tailscale" not in rendered
    assert "tunnelholder-tailscale-update" not in rendered
    assert "rc-service tailscale" not in rendered
    assert "/etc/nftables.d/tunnelholder.nft" in rendered
    # The updater needs curl and jq in the guest.
    assert "apk add --no-cache ca-certificates curl jq nftables python3" in rendered
    assert "rc-service tunnelholder-firewall start" in rendered


@pytest.mark.parametrize(
    ("login", "user"),
    [("alice", "alice"), ("admin", "lima"), ("Alice", "lima"), ("j.doe", "lima")],
)
def test_guest_user_follows_limas_rule(config, th_env, monkeypatch, login, user):
    env, _ = th_env
    monkeypatch.setattr(guest, "_login_name", lambda: login)
    rendered = render_lima(config, "vm", client_platform="darwin")
    assert f'\nuser:\n  name: "{user}"\n' in rendered
    users = {
        alias.name: dict(alias.options)["User"].strip('"')
        for alias in render(config, env)
    }
    # The Lima alias logs in as the guest's user; other aliases keep their own.
    assert users == {
        "vm": user,
        **{name: "alice" for name in users if name != "vm"},
    }


def test_tunnels_expected_on_holder(config):
    assert config.tunnels_expected_on("vm") == ("campus", "lab", "tailnet")
    assert config.tunnels_expected_on("office") == ("campus",)

    cluster = config.destinations["cluster"]
    destinations = dict(reversed(tuple(config.destinations.items())))
    destinations["second-cluster"] = cluster
    config = replace(config, destinations=destinations)
    assert config.tunnels_expected_on("vm") == ("campus", "lab", "tailnet")


def test_guest_files_omit_old_instance_name():
    old_name = b"gw" + b"0"
    for path in GUEST.iterdir():
        if path.is_file():
            assert old_name not in path.read_bytes(), path.name


@pytest.mark.parametrize(
    "script", ["tailscale-update", "tailscale.openrc", "firewall.openrc"]
)
def test_guest_shell_syntax(script):
    result = subprocess.run(
        ["sh", "-n"],
        input=GUEST.joinpath(script).read_text(encoding="utf-8"),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.lima
def test_lima_validates_rendered_definition(config, th_env):
    limactl = shutil.which("limactl")
    assert limactl is not None
    env, home = th_env
    path = home / "lima-vm.yaml"
    path.write_text(render_lima(config, "vm"), encoding="utf-8")
    result = subprocess.run(
        [limactl, "validate", str(path)],
        env={**env, "LIMA_HOME": str(home / ".lima")},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
