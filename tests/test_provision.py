import hashlib
import json
import shlex
import shutil
import subprocess
import sys
from importlib.resources import files
from zipfile import ZipFile

import pytest

from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, provision
from tunnelholder.ssh.render import render_text

_CONFIG = """
default_holder = "vm"

[holder.vm]
kind = "lima"
ssh_port = 2223
{lima_options}

[holder.office]
kind = "ssh"
ssh = "alice@office.example.org"

[holder.lab]
kind = "local"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.lab]
host = "lab.example.org"
tunnel = "campus"
routes = ["{route}"]
"""
_FIREWALL = files("tunnelholder.guest").joinpath("firewall.nft").read_bytes()
_UPDATER = "/usr/local/sbin/tunnelholder-tailscale-update"
# A tailnet expected on the Lima holder, with its own UDP port.
_TAILNET = """
[tunnel.tailnet]
kind = "tailscale"
udp_port = 41642

[destination.desk]
host = "100.64.0.9"
tunnel = "tailnet"
routes = ["vm"]
"""
_OPENVPN = """
[tunnel.provider]
kind = "openvpn"
config = "/example/provider.ovpn"

[destination.login]
host = "login.example.org"
tunnel = "provider"
routes = ["vm"]
"""
_APK = "sudo -n apk add openconnect vpn-slice bind-tools"
# A stanza of the user's own for the Lima alias, read before the generated ones.
_OTHER_VM = "Host vm\n    HostName office.example.org\n    Port 2202\n\n"


@pytest.fixture
def configure(th_env):
    env, _ = th_env
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)

    def load(
        route="vm",
        user_ssh="",
        generated=True,
        extra="",
        *,
        kind="anyconnect",
        network=None,
    ):
        lima_options = f'network = "{network}"\n' if network else ""
        text = _CONFIG.format(route=route, lima_options=lima_options).replace(
            'kind = "anyconnect"', f'kind = "{kind}"'
        )
        path.write_text(text + extra, encoding="utf-8")
        config = load_config(path, env=env)
        # ssh -G reads this file through -F, as after th ssh install.
        ssh = paths.ssh_config_path(env)
        ssh.parent.mkdir(exist_ok=True)
        ssh.write_text(
            user_ssh + (render_text(config, env) if generated else ""),
            encoding="utf-8",
        )
        return config

    return load


def _ssh_calls(calls):
    return [
        call
        for call in calls()
        if call["program"] == "ssh" and "-G" not in call["args"]
    ]


def _commands(calls):
    return [shlex.split(call["args"][-1])[-1] for call in _ssh_calls(calls)]


def _remote(script):
    return shlex.join(["exec", "/bin/sh", "-c", script])


def _hello(interface_version=interface.INTERFACE_VERSION, version=__version__):
    return json.dumps({"interface": interface_version, "version": version}) + "\n"


def _lima_replies(config, env, *, apk=_APK):
    return {
        _remote(provision._CHRONY_PROVISION): {"read_stdin": True},
        _remote(apk): {},
        _remote(provision._TUN_INSTALL): {},
        _remote(provision._TUN_ENABLE): {},
        _remote(provision._FIREWALL_INSTALL): {"read_stdin": True},
        _remote(provision._LIMA_INSTALL): {"read_stdin": True},
        interface.session_args(config, "vm", "hello", env=env)[-1]: {
            "stdout": _hello()
        },
    }


def _loopback_install(loopback_holder, alias="office.example.org"):
    home = loopback_holder(alias)
    # The loopback's PATH contains only its fixture directories.
    for name in ("cat", "chmod", "mkdir", "mktemp", "mv", "rm", "tee"):
        (home / "bin" / name).symlink_to(shutil.which(name))
    return home


def _write_python(path, output):
    path.write_text(
        '#!/bin/sh\nif [ "$1" = --version ]; then\n'
        f"    printf '%s' {shlex.quote(output)}\n"
        "else\n"
        f'    exec {shlex.quote(sys.executable)} "$@"\n'
        "fi\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def _run_script(home, script, data):
    """Run an install script as the holder's login shell would, in its test home."""
    env = {
        "HOME": str(home),
        "PATH": str(home / "bin"),
        "TMPDIR": str(home / "tmp"),
        "LC_ALL": "C",
    }
    command = ["/bin/sh", "-c", script]
    return subprocess.run(command, env=env, input=data, capture_output=True)


def _scripted_python_probe(home, state, chosen, prefix=""):
    # Omit .local/bin from PATH for the probe. The install and hello run in loopback.
    probe = _run_script(home, prefix + provision._PYTHON_PROBE, b"")
    assert probe.returncode == 0, probe.stderr
    # macOS requires a binary interpreter when executing the installed archive.
    chosen.unlink()
    chosen.symlink_to(sys.executable)
    state.update(
        lambda data: data["hosts"]["office.example.org"].update(
            {_remote(provision._PYTHON_PROBE): {"stdout": probe.stdout.decode("ascii")}}
        )
    )


def _moved(script, target, path):
    """Point a script's system target at a path in the holder's test home."""
    assert script.count(f"target={target};") == 1
    path.parent.mkdir(parents=True, exist_ok=True)
    return script.replace(f"target={target};", f"target={shlex.quote(str(path))};")


def test_archive_is_reproducible_and_runs_in_an_isolated_python(th_env):
    env, _ = th_env
    with provision.build_archive(env) as first, provision.build_archive(env) as second:
        assert first.parent.stat().st_mode & 0o777 == 0o700
        assert first.read_bytes() == second.read_bytes()
        with ZipFile(first) as archive:
            assert archive.read("tunnelholder/guest/firewall.nft") == _FIREWALL
            assert "tunnelholder/config/example.toml" in archive.namelist()
        python = getattr(sys, "_base_executable", sys.executable)

        def run(*args):
            return subprocess.check_output([python, "-I", first, *args], env=env)

        assert run("--version") == f"tunnelholder {__version__}\n".encode()
        hello = json.loads(run("agent", "hello"))
        assert hello["version"] == __version__
        assert hello["interface"] == interface.INTERFACE_VERSION
    assert not first.exists()


def test_archive_varies_only_by_first_line(th_env):
    env, _ = th_env
    first_line = b"#!/p/python3.12\n"
    with (
        provision.build_archive(env) as default,
        provision.build_archive(env, first_line=first_line) as custom,
    ):
        assert default.read_bytes().startswith(b"#!/usr/bin/env python3\n")
        assert custom.read_bytes().startswith(first_line)
        assert (
            custom.read_bytes().partition(b"\n")[2]
            == default.read_bytes().partition(b"\n")[2]
        )
        assert (
            subprocess.check_output([sys.executable, custom, "--version"], env=env)
            == f"tunnelholder {__version__}\n".encode()
        )


@pytest.mark.parametrize("kind", ["anyconnect", "globalprotect"])
@pytest.mark.parametrize(
    "route, openvpn, apk",
    [
        ("office", False, None),
        ("vm", False, _APK),
        ("office", True, "sudo -n apk add openvpn"),
        ("vm", True, _APK + " openvpn"),
    ],
)
def test_lima_provision(
    th_env, configure, state, calls, run_th, kind, route, openvpn, apk
):
    env, _ = th_env
    config = configure(route, extra=_OPENVPN if openvpn else "", kind=kind)
    replies = _lima_replies(config, env, apk=apk or _APK)
    state.update(lambda data: data["hosts"].update(vm=replies))
    target, options = interface.ssh_options(config, "vm", env=env)
    with provision.build_archive(env) as archive:
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()

    result = run_th("holder", "provision")
    assert result.returncode == 0, result.stderr
    commands = _commands(calls)
    setup = [provision._CHRONY_PROVISION]
    if apk:
        setup += [apk, provision._TUN_INSTALL, provision._TUN_ENABLE]
        assert "-n" in _ssh_calls(calls)[2]["args"]
    assert commands[:-3] == setup
    firewall, install, hello = commands[-3:]
    assert firewall.index("sudo -n nft -c -f") < firewall.index(
        "sudo -n install -m 644"
    )
    assert "sudo -n rc-service tunnelholder-firewall start" in firewall
    assert "sudo -n nft -f" in firewall
    assert "sudo -n rc-update add tunnelholder-firewall boot" in firewall
    assert "target=/etc/nftables.d/tunnelholder.nft" in firewall
    assert 'sudo -n mktemp -d "${target}.XXXXXXXX"' in install
    assert "target=/usr/local/bin/tunnelholder" in install
    assert install.index('"$archive" --version') < install.index(
        "sudo -n install -m 755"
    )
    assert hello == "hello"
    for call in _ssh_calls(calls):
        args = call["args"]
        end = args.index("--")
        assert args[end - len(options) : end] == options
        assert args[end + 1] == target == "vm"
    chrony_call, *_, firewall_call, copy_call, hello_call = _ssh_calls(calls)
    assert chrony_call["stdin"].encode() == (
        files("tunnelholder.guest").joinpath("chrony.sh").read_bytes()
    )
    assert firewall_call["stdin"].encode() == _FIREWALL
    assert copy_call["stdin_sha256"] == digest
    assert "stdin" not in copy_call
    assert "-n" in hello_call["args"]


def test_lima_provision_requires_usable_tun(th_env, configure, state, calls, run_th):
    env, _ = th_env
    replies = _lima_replies(configure(), env)
    replies[_remote(provision._TUN_ENABLE)] = {"code": 42}
    state.update(lambda data: data["hosts"].update(vm=replies))

    result = run_th("holder", "provision", "vm")
    assert result.returncode == 1
    assert "Lima holder 'vm' has no usable /dev/net/tun for VPNs." in result.stderr
    assert "guest user can open /dev/net/tun" in result.stderr
    assert _commands(calls)[-1] == provision._TUN_ENABLE


@pytest.mark.parametrize("device", ["loaded", "loadable", "unusable"])
def test_lima_tun_enable(loopback_holder, state, device):
    home = _loopback_install(loopback_holder, "vm")
    config = home / "etc/modules-load.d"
    config.mkdir(parents=True)
    other = config / "site.conf"
    other.write_text("other-module\n", encoding="utf-8")
    tun = config / "tunnelholder-tun.conf"

    # Stand in for a guest where modprobe may expose a working device.
    script = provision._TUN_ENABLE.replace(
        provision._TUN_PROBE, '[ -f "$HOME/tun-ready" ] || return 42'
    )
    marker = home / "tun-ready"
    if device == "loaded":
        marker.touch()
    modprobe = home / "bin/modprobe"
    action = ': > "$HOME/tun-ready"' if device == "loadable" else ":"
    modprobe.write_text(
        f'#!/bin/sh -eu\n[ "$*" = tun ]\nprintf "tun\\n" >> "$HOME/loaded"\n{action}\n',
        encoding="utf-8",
    )
    modprobe.chmod(0o755)
    expected_status = 42 if device == "unusable" else 0
    for _ in range(2):
        result = _run_script(home, provision._TUN_INSTALL, b"")
        assert result.returncode == 0, result.stderr
        assert tun.read_bytes() == b"tun\n"
        assert tun.stat().st_mode & 0o777 == 0o644
        result = _run_script(home, script, b"")
        assert result.returncode == expected_status, result.stderr
    assert state.load()["runlevels"] == {"boot": ["modules"]}
    assert other.read_text(encoding="utf-8") == "other-module\n"
    loads = home / "loaded"
    if device == "loaded":
        assert not loads.exists()
    else:
        assert loads.read_text(encoding="utf-8") == "tun\n" * (
            1 if marker.exists() else 2
        )


@pytest.mark.parametrize("fail_service", [False, True])
def test_vz_nat_provision_installs_inactive_bridge(
    th_env, configure, loopback_holder, state, calls, run_th, fail_service
):
    env, _ = th_env
    config = configure("office", network="vz-nat")
    home = _loopback_install(loopback_holder, "vm")
    replies = _lima_replies(config, env)
    state.update(lambda data: data["hosts"]["vm"].update(replies))
    service = home / "etc/init.d/tunnelholder-bridge"
    if fail_service:
        service.parent.parent.mkdir()
        service.parent.touch()

    result = run_th("holder", "provision")
    if fail_service:
        assert result.returncode == 1
        assert "install /etc/init.d/tunnelholder-bridge" in result.stderr
        assert not service.exists()
    else:
        assert result.returncode == 0, result.stderr
    guest = files("tunnelholder.guest")
    program = home / "usr/local/sbin/tunnelholder-bridge"
    assert program.read_bytes() == guest.joinpath("bridge.py").read_bytes()
    assert program.stat().st_mode & 0o777 == 0o755
    if not fail_service:
        assert service.read_bytes() == guest.joinpath("bridge.openrc").read_bytes()
        assert service.stat().st_mode & 0o777 == 0o755
    assert not any(
        call["program"] in {"apk", "rc-service", "rc-update"} for call in calls()
    )


@pytest.mark.parametrize("generated", [True, False])
@pytest.mark.parametrize("verb", ["provision", "create"])
def test_lima_alias_reaching_another_machine(
    th_env, configure, state, calls, run_th, verb, generated
):
    env, _ = th_env
    # The stand-in would answer every step, as the other machine might.
    replies = _lima_replies(configure(), env)
    state.update(lambda data: data["hosts"].update(vm=replies))
    configure(user_ssh=_OTHER_VM, generated=generated)
    result = run_th("holder", verb, "vm")
    assert result.returncode == 1
    assert "SSH alias 'vm' does not reach Lima holder 'vm'" in result.stderr
    assert "hostname 'office.example.org', expected '127.0.0.1'" in result.stderr
    assert "th ssh install" in result.stderr
    # ssh -G alone ran: no session reached the remote side, and create built nothing.
    assert _ssh_calls(calls) == []
    assert {call["program"] for call in calls()} <= {"ssh", "limactl"}
    limactl = [call["args"] for call in calls() if call["program"] == "limactl"]
    assert not any("start" in args for args in limactl)
    assert "th-vm" not in state.load()["instances"]


@pytest.mark.parametrize(
    ("verb", "old_hello"),
    [
        pytest.param("provision", _hello(), id="provision"),
        pytest.param("update", _hello(version="0.0.1"), id="old-package"),
        pytest.param("update", _hello(1), id="old-interface"),
    ],
)
def test_ssh_copy_and_update_in_loopback(
    th_env, configure, loopback_holder, calls, run_th, verb, old_hello
):
    env, _ = th_env
    config = configure("office")
    home = _loopback_install(loopback_holder)
    _write_python(home / "bin/python3", "Python 3.12.0\n")
    _write_python(home / "bin/python3.14", "Python 3.14.0\n")
    destination = home / ".local/bin/tunnelholder"
    destination.write_text(f"#!/bin/sh\nprintf '%s\\n' '{old_hello.strip()}'\n")
    target, options = interface.ssh_options(config, "office", env=env)
    _, read_only = interface.ssh_options(config, "office", read_only=True, env=env)

    result = run_th("holder", verb, "office")
    assert result.returncode == 0, result.stderr
    assert destination.stat().st_mode & 0o777 == 0o755
    assert list(destination.parent.iterdir()) == [destination]
    with provision.build_archive(env) as archive:
        assert destination.read_bytes() == archive.read_bytes()
    expected = [provision._PYTHON_PROBE, provision._SSH_INSTALL, "hello"]
    if verb == "update":
        assert f"office: Updated to TunnelHolder {__version__}." in result.stdout
        expected.insert(0, "hello")
        # The update ends with the Tailscale step, in a read-only session.
        expected.append("tailscale version")
    assert _commands(calls) == expected
    for call, command in zip(_ssh_calls(calls), expected, strict=True):
        args = call["args"]
        end = args.index("--")
        shared = read_only if command == "tailscale version" else options
        assert args[end - len(shared) : end] == shared
        assert args[end + 1] == target == "alice@office.example.org"
        assert not any(
            command in args[-1] for command in ("nft", "rc-update", "rc-service", "apk")
        )
    assert not any(
        call["program"] in {"nft", "rc-update", "rc-service", "apk"} for call in calls()
    )


@pytest.mark.parametrize(
    ("candidates", "chosen"),
    [
        pytest.param(
            {".local/bin/python3.12": "3.12.0"},
            ".local/bin/python3.12",
            id="home-minor",
        ),
        pytest.param(
            {"bin/python3.13": "3.13.0", "bin/python3.12": "3.12.0"},
            "bin/python3.13",
            id="newer-path-minor",
        ),
        pytest.param(
            {".local/bin/python3": "3.12.0"}, ".local/bin/python3", id="home-python3"
        ),
    ],
)
def test_ssh_provision_uses_alternate_python(
    configure, loopback_holder, run_th, state, candidates, chosen
):
    configure("office")
    home = _loopback_install(loopback_holder)
    _write_python(home / "bin/python3", "Python 3.9.0\n")
    for path, version in candidates.items():
        _write_python(home / path, f"Python {version}\n")

    _scripted_python_probe(home, state, home / chosen)

    result = run_th("holder", "provision", "office")
    assert result.returncode == 0, result.stderr
    assert f"office: TunnelHolder {__version__} ready." in result.stdout
    archive = home / ".local/bin/tunnelholder"
    with archive.open("rb") as stream:
        assert stream.readline() == f"#!{home / chosen}\n".encode()


def test_env_python_at_an_unusual_path(loopback_holder):
    home = _loopback_install(loopback_holder)
    directory = home / "bin@office"
    directory.mkdir()
    (directory / "python3").symlink_to(sys.executable)
    probe = _run_script(
        home, f"PATH={shlex.quote(str(directory))}\n" + provision._PYTHON_PROBE, b""
    )
    assert provision._python_first_line(probe, "office") == b"#!/usr/bin/env python3\n"


def test_ssh_probe_skips_unsafe_paths_and_multiline_versions(
    configure, loopback_holder, run_th, state
):
    configure("office")
    home = _loopback_install(loopback_holder)
    _write_python(home / "bin/python3", "Python 3.9.0\n")
    _write_python(home / "bin/python3.11", "Python 3.11.0\n")
    _write_python(home / "bin/python3.12", "Python 3.12.0\n\n")
    extra_path = [home / "a space", home / "line\nbreak"]
    for name, directory in zip(("python3.14", "python3.13"), extra_path, strict=True):
        directory.mkdir()
        _write_python(directory / name, "Python 3.14.0\n")
    extra = shlex.quote(":".join(map(str, extra_path)))
    _scripted_python_probe(
        home, state, home / "bin/python3.11", prefix=f"PATH={extra}:$PATH\n"
    )

    result = run_th("holder", "provision", "office")
    assert result.returncode == 0, result.stderr
    with (home / ".local/bin/tunnelholder").open("rb") as stream:
        assert stream.readline() == f"#!{home / 'bin/python3.11'}\n".encode()


def test_ssh_validation_failure_preserves_install(configure, loopback_holder, run_th):
    configure()
    home = _loopback_install(loopback_holder)
    destination = home / ".local/bin/tunnelholder"
    previous = destination.read_bytes()
    python = home / "bin/python3"
    python.write_text(
        '#!/bin/sh\n[ "$1" = --version ] || exit 7\nprintf "Python 3.11.0\\n"\n',
        encoding="utf-8",
    )
    result = run_th("holder", "provision", "office")
    assert result.returncode == 1
    assert "install TunnelHolder" in result.stderr
    assert destination.read_bytes() == previous
    assert list(destination.parent.iterdir()) == [destination]


@pytest.mark.parametrize("kind", ["ssh", "lima"])
def test_empty_upload_keeps_previous_copy(loopback_holder, kind):
    home = _loopback_install(loopback_holder)
    destination = home / ".local/bin/tunnelholder"
    script = provision._SSH_INSTALL
    if kind == "lima":
        destination = home / "usr/local/bin/tunnelholder"
        script = _moved(
            provision._LIMA_INSTALL, "/usr/local/bin/tunnelholder", destination
        )
        destination.write_bytes((home / ".local/bin/tunnelholder").read_bytes())
    previous = destination.read_bytes()
    result = _run_script(home, script, b"")
    assert result.returncode == 1
    assert destination.read_bytes() == previous
    assert list(destination.parent.iterdir()) == [destination]


@pytest.mark.parametrize("full", [True, False])
def test_rule_write_replaces_rules_whole(loopback_holder, calls, full):
    home = _loopback_install(loopback_holder)
    rules = home / "etc/nftables.d/tunnelholder.nft"
    script = _moved(
        provision._FIREWALL_INSTALL, "/etc/nftables.d/tunnelholder.nft", rules
    )
    # The guest has the service from its definition.
    (home / "etc/init.d").mkdir(parents=True)
    (home / "etc/init.d/tunnelholder-firewall").touch()
    previous = b"# previous rules\n"
    rules.write_bytes(previous)
    if full:
        # The write stops partway and install fails.
        (home / "bin/install").unlink()
        (home / "bin/install").write_text(
            '#!/bin/sh\nprintf "table inet" > "$4"\nexit 1\n', encoding="utf-8"
        )
        (home / "bin/install").chmod(0o700)
    result = _run_script(home, script, _FIREWALL)
    assert result.returncode == (1 if full else 0), result.stderr
    # The script stops at the interrupted write, not before it.
    commands = [call["args"][1] for call in calls() if call["program"] == "sudo"]
    assert commands == ["nft", "mktemp", "install"] + (
        ["rm"] if full else ["mv", "rc-service", "rc-service", "rc-update"]
    )
    assert rules.read_bytes() == (previous if full else _FIREWALL)
    assert list(rules.parent.iterdir()) == [rules]
    if not full:
        assert rules.stat().st_mode & 0o777 == 0o644
        assert ["add", "tunnelholder-firewall", "boot"] in [
            call["args"] for call in calls() if call["program"] == "rc-update"
        ]


def test_tailnet_added_after_create(configure, loopback_holder, state, calls, run_th):
    # The guest was created before the tailnet was configured for it.
    home = loopback_holder("vm")
    for tool in ("chmod", "mkdir", "mktemp", "mv", "rm", "tee"):
        (home / "bin" / tool).symlink_to(shutil.which(tool))
    configure("office", extra=_TAILNET)
    replies = {
        _remote(provision._CHRONY_PROVISION): {"read_stdin": True},
        _remote(provision._FIREWALL_INSTALL): {"read_stdin": True},
        # The guest's updater would download Tailscale.
        _remote(provision._TAILSCALE_ENABLE): {},
        _remote(provision._LIMA_INSTALL): {"read_stdin": True},
    }
    state.update(
        lambda data: (
            data["hosts"]["vm"].update(replies),
            data["instances"].update({"th-vm": {"status": "Running"}}),
            data.update(backend_state="Running"),
        )
    )
    before = run_th("holder", "start")
    assert before.returncode == 1
    assert "Could not check or start Tailscale on 'vm'" in before.stderr
    assert "If Tailscale is not installed there, run th holder provision vm." in (
        before.stderr
    )

    provisioned = run_th("holder", "provision")
    assert provisioned.returncode == 0, provisioned.stderr
    service = home / "etc/init.d/tailscale"
    assert "--port=41642 " in service.read_text(encoding="utf-8")
    assert service.stat().st_mode & 0o777 == 0o755
    updater = home / _UPDATER.lstrip("/")
    guest = files("tunnelholder.guest")
    assert updater.read_bytes() == guest.joinpath("tailscale-update").read_bytes()
    assert updater.stat().st_mode & 0o777 == 0o755
    sessions = _commands(calls)
    assert sessions[sessions.index(provision._CHRONY_PROVISION) :] == [
        provision._CHRONY_PROVISION,
        provision._FIREWALL_INSTALL,
        provision._file_install("/etc/init.d/tailscale", "755"),
        provision._file_install(_UPDATER, "755"),
        provision._TAILSCALE_ENABLE,
        provision._LIMA_INSTALL,
        "hello",
    ]

    after = run_th("holder", "start")
    assert after.returncode == 0, after.stderr
    assert state.load()["services"]["tailscale"] == "started"


@pytest.mark.parametrize("installed", [False, True])
def test_tailscale_enable_installs_only_when_absent(
    th_env, configure, loopback_holder, calls, monkeypatch, installed
):
    env, _ = th_env
    home = _loopback_install(loopback_holder)
    binary = home / "usr/local/lib/tailscale/current/tailscale"
    script = provision._TAILSCALE_ENABLE.replace(
        "/usr/local/lib/tailscale/current/tailscale", shlex.quote(str(binary))
    )
    if installed:
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
    updater = home / _UPDATER.lstrip("/")
    updater.parent.mkdir(parents=True)
    record = home / "updater.args"
    updater.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$*\" > {shlex.quote(str(record))}\n"
    )
    updater.chmod(0o755)
    result = _run_script(home, script, b"")
    assert result.returncode == 0, result.stderr
    assert record.exists() is not installed
    if not installed:
        assert record.read_text() == "--install-only\n"
    assert ["add", "tailscale", "default"] in [
        call["args"] for call in calls() if call["program"] == "rc-update"
    ]

    # The step that sends it waits as long as the updater may take.
    sent = []

    def remote(target, options, command, env, data=None, *, timeout=180):
        sent.append((command, timeout))
        return subprocess.CompletedProcess([], 0, b"", b"")

    monkeypatch.setattr(provision, "_remote", remote)
    config = configure("office", extra=_TAILNET)
    provision._install_tailscale(config, "vm", "vm", [], env)
    assert sent[-1] == (provision._TAILSCALE_ENABLE, provision.UPDATER_TIMEOUT)
    assert [limit for _, limit in sent[:-1]] == [180, 180]


@pytest.mark.parametrize("python", ["env\0/usr/bin/python3\0Python 3.10.12\n\0", ""])
def test_ssh_requires_python(th_env, configure, state, calls, python):
    env, _ = th_env
    config = configure()
    state.update(
        lambda data: data["hosts"].update(
            {
                "office.example.org": {
                    _remote(provision._PYTHON_PROBE): {"stdout": python}
                }
            }
        )
    )
    with pytest.raises(ActionFailed) as raised:
        provision.provision_holder(config, "office", env)
    [problem] = raised.value.problems
    assert problem.code == "holder-python"
    assert "Python 3.11" in problem.message
    assert "sudo apt install python3.11" in problem.fix
    assert problem.fix.endswith(
        "Or install one under the home directory, for example with uv python install "
        "3.12, which puts python3.12 in ~/.local/bin."
    )
    assert _commands(calls) == [provision._PYTHON_PROBE]


def test_provision_refuses_another_interface(th_env, configure, run_th, state, calls):
    env, _ = th_env
    config = configure()
    replies = _lima_replies(config, env)
    hello = interface.session_args(config, "vm", "hello", env=env)[-1]
    replies[hello] = {"stdout": _hello(interface.INTERFACE_VERSION + 1)}
    state.update(lambda data: data["hosts"].update(vm=replies))
    result = run_th("holder", "provision")
    assert result.returncode == 1
    assert "does not speak interface" in result.stderr
    assert _commands(calls)[-2:] == [provision._LIMA_INSTALL, "hello"]


def test_equal_versions_skip_copy(th_env, configure, run_th, state, calls):
    env, _ = th_env
    config = configure()
    replies = _lima_replies(config, env)
    # The update ends with the Tailscale step.
    updater = "sudo -n /usr/local/sbin/tunnelholder-tailscale-update"
    replies[_remote("tailscale version")] = {"stdout": "1.2.3\n"}
    replies[_remote(updater)] = {"stdout": "Tailscale 1.2.3 is current.\n"}
    state.update(lambda data: data["hosts"].update(vm=replies))
    result = run_th("holder", "update")
    assert result.returncode == 0, result.stderr
    assert "is current" in result.stdout
    assert _commands(calls) == ["hello", "tailscale version", updater]


def test_local_provision_and_status(configure, run_th, calls):
    configure()
    provisioned = run_th("holder", "provision", "lab")
    assert provisioned.returncode == 0, provisioned.stderr
    status = run_th("holder", "status", "lab")
    assert status.returncode == 0, status.stderr
    assert (
        f"TunnelHolder {__version__}, interface {interface.INTERFACE_VERSION}"
        in status.stdout
    )
    assert calls() == []


def test_status_reports_remote_versions(th_env, configure, run_th, state):
    env, _ = th_env
    config = configure()
    hello = interface.session_args(config, "office", "hello", read_only=True, env=env)[
        -1
    ]
    state.update(
        lambda data: data["hosts"].update(
            {
                "office.example.org": {
                    "true": {},
                    hello: {"stdout": _hello(version="0.0.1")},
                }
            }
        )
    )
    result = run_th("holder", "status", "office")
    assert result.returncode == 0, result.stderr
    assert "office: reachable" in result.stdout
    assert (
        f"TunnelHolder 0.0.1, interface {interface.INTERFACE_VERSION}" in result.stdout
    )


def test_status_reports_another_interface(th_env, configure, run_th, state):
    env, _ = th_env
    config = configure()
    hello = interface.session_args(config, "office", "hello", read_only=True, env=env)
    state.update(
        lambda data: data["hosts"].update(
            {
                "office.example.org": {
                    "true": {},
                    hello[-1]: {"stdout": _hello(1, version="0.1.1")},
                }
            }
        )
    )
    result = run_th("holder", "status", "office")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "office: reachable\n"
    assert result.stderr.splitlines() == [
        "Holder 'office' does not speak interface 3. "
        "It reports TunnelHolder 0.1.1, interface 1.",
        "th holder provision office",
    ]
