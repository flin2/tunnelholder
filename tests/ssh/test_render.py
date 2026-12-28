import os
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

import pytest

from tunnelholder import __version__, paths
from tunnelholder.config import load_config
from tunnelholder.config.model import Holder
from tunnelholder.errors import ConfigError
from tunnelholder.guest import lima_user
from tunnelholder.holder.interface import _LAUNCHER, _local_command
from tunnelholder.names import AliasOrigin
from tunnelholder.run import run
from tunnelholder.ssh.render import INCLUDE_LINE, render, render_text, socket_id

EXAMPLE = Path(__file__).resolve().parents[2] / "examples/config.toml"
GOLDEN = Path(__file__).with_name("golden") / "example.conf"


def _login_name():
    # The Lima alias logs in as the guest's user, from Lima's rule for the login name.
    return lima_user()


def _socket_paths(config, env):
    return {alias.name: alias.socket_path for alias in render(config, env)}


def _ssh_options(env, config_path, alias):
    result = run(["ssh", "-G", "-F", config_path, alias], env=env, timeout=10)
    options = defaultdict(list)
    for line in result.stdout.splitlines():
        keyword, value = line.split(" ", 1)
        options[keyword].append(value)
    return options


_RELAY_EXAMPLE = """\
default_holder = "lab"

[holder.lab]
kind = "ssh"
ssh = "alice@lab.example.edu"
vpn_mode = "namespace"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "login.example.edu"
user = "alice"
tunnel = "campus"
routes = ["lab"]
"""
_RELAY_ARGS = ["agent", "relay", "--holder", "lab", "campus", "login.example.edu", "22"]


@pytest.fixture
def relay_config(th_env):
    env, _ = th_env
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)
    path.write_text(_RELAY_EXAMPLE, encoding="utf-8")
    return path


@pytest.mark.parametrize("kind", ["ssh", "lima", "local"])
def test_relay_stanza(th_env, run_th, relay_config, kind):
    env, home = th_env
    chain = ["cluster-lab", ["login.example.edu", 22, "alice"], ["relay", "campus"]]
    if kind != "ssh":
        text = _RELAY_EXAMPLE.replace(
            'kind = "ssh"\nssh = "alice@lab.example.edu"', f'kind = "{kind}"'
        )
        relay_config.write_text(text, encoding="utf-8")
    if kind == "local":
        if sys.platform != "linux":
            pytest.skip("a local namespace-mode holder needs a Linux client")
        proxy = shlex.join([*_local_command(), *_RELAY_ARGS]).replace("%", "%%")
    else:
        target = "alice@lab.example.edu"
        if kind == "lima":
            target = "lab"
            chain.append(["127.0.0.1", 2223, _login_name()])
        else:
            chain.append(target)
        quote = """'"'"'"""
        proxy = (
            f"ssh -T -o RemoteCommand=none -- {target} "
            f"'exec /bin/sh -c {quote}{_LAUNCHER}{quote} "
            "tunnelholder agent relay --holder lab campus login.example.edu 22'"
        )

    result = run_th("ssh", "show")
    assert result.returncode == 0, result.stderr
    assert (
        result.stdout.rsplit("\n\n", 1)[1]
        == f"""\
Host cluster-lab
    HostName login.example.edu
    User "alice"
    Port 22
    ProxyCommand {proxy}
    ForwardAgent no
    ControlMaster auto
    ControlPath "{paths.ssh_control_dir(env) / socket_id(chain)}"
    ControlPersist 12h
    ServerAliveInterval 60
    ServerAliveCountMax 10
"""
    )
    rendered = home / "rendered.conf"
    rendered.write_text(result.stdout, encoding="utf-8")
    effective = _ssh_options(env, rendered, "cluster-lab")
    assert effective["proxycommand"] == [proxy]
    assert effective["proxyjump"] in ([], ["none"])
    if kind == "lima":
        management = _ssh_options(env, rendered, "lab")
        assert management["hostname"] == ["127.0.0.1"]
        assert management["port"] == ["2223"]
        assert management["stricthostkeychecking"] in (["yes"], ["true"])
        assert management["userknownhostsfile"] == [
            str(paths.ssh_known_hosts_path("lab", env))
        ]


@pytest.mark.parametrize("kind", ["ssh", "lima"])
def test_relay_selection_requires_namespace_and_vpn(th_env, relay_config, kind):
    env, _ = th_env
    text = _RELAY_EXAMPLE
    target = "alice@lab.example.edu"
    if kind == "lima":
        text = text.replace(
            'kind = "ssh"\nssh = "alice@lab.example.edu"', 'kind = "lima"'
        )
        target = "lab"
    relay_config.write_text(
        text.replace('routes = ["lab"]', 'routes = ["lab", "office"]')
        + """
[holder.office]
kind = "ssh"
ssh = "alice@office.example.edu"

[tunnel.mesh]
kind = "tailscale"

[destination.directly-reachable]
host = "public.example.edu"
routes = ["lab"]

[destination.mesh]
host = "mesh.example.edu"
tunnel = "mesh"
routes = ["lab"]
""",
        encoding="utf-8",
    )
    aliases = {
        alias.name: dict(alias.options)
        for alias in render(load_config(relay_config, env), env)
    }
    assert "ProxyCommand" in aliases["cluster-lab"]
    for name, jump in (
        ("cluster-office", "alice@office.example.edu"),
        ("directly-reachable-lab", target),
        ("mesh-lab", target),
    ):
        assert aliases[name]["ProxyJump"] == jump
        assert "ProxyCommand" not in aliases[name]


@pytest.mark.parametrize("inner_mode", ["system", "namespace"])
def test_relay_socket_follows_generated_targets(th_env, relay_config, inner_mode):
    env, _ = th_env
    text = (
        _RELAY_EXAMPLE.replace("alice@lab.example.edu", "gateway-office")
        + f"""
[holder.office]
kind = "ssh"
ssh = "alice@office.example.edu"
vpn_mode = "{inner_mode}"

[tunnel.other]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.gateway]
host = "gateway.example.edu"
user = "alice"
tunnel = "campus"
routes = ["office"]
"""
    )
    relay_config.write_text(text, encoding="utf-8")
    before = _socket_paths(load_config(relay_config, env), env)
    chain = [
        "cluster-lab",
        ["login.example.edu", 22, "alice"],
        ["relay", "campus"],
        ["gateway.example.edu", 22, "alice"],
    ]
    if inner_mode == "namespace":
        chain.append(["relay", "campus"])
    chain.append("alice@office.example.edu")
    assert before["cluster-lab"].name == socket_id(chain)
    for original, changed, changes_socket in (
        (
            'tunnel = "campus"\nroutes = ["lab"]',
            'tunnel = "other"\nroutes = ["lab"]',
            True,
        ),
        ('ssh = "gateway-office"', 'ssh = "alice@lab.example.edu"', True),
        ('host = "gateway.example.edu"', 'host = "new-gateway.example.edu"', True),
        (
            'tunnel = "campus"\nroutes = ["office"]',
            'tunnel = "other"\nroutes = ["office"]',
            inner_mode == "namespace",
        ),
    ):
        relay_config.write_text(text.replace(original, changed), encoding="utf-8")
        after = _socket_paths(load_config(relay_config, env), env)
        assert (after["cluster-lab"] != before["cluster-lab"]) == changes_socket


@pytest.mark.parametrize("shell", ["/bin/sh", "fish"])
def test_relay_proxy_shell_argv(th_env, run_th, relay_config, calls, shell):
    program = shutil.which(shell)
    if program is None:
        pytest.skip(f"{shell} is not installed")
    env, home = th_env
    target = "alice@lab%example.edu$HOME"
    relay_config.write_text(
        _RELAY_EXAMPLE.replace("alice@lab.example.edu", target), encoding="utf-8"
    )
    result = run_th("ssh", "show")
    assert result.returncode == 0, result.stderr
    rendered = home / "rendered.conf"
    rendered.write_text(result.stdout, encoding="utf-8")
    [proxy] = _ssh_options(env, rendered, "cluster-lab")["proxycommand"]
    assert "'alice@lab%%example.edu$HOME'" in proxy
    assert proxy.count("%") == 2
    # OpenSSH collapses each %% before it starts the shell.
    subprocess.run(
        [program, "-c", proxy.replace("%%", "%")], env=env, timeout=5, check=False
    )
    remote = shlex.join(
        ["exec", "/bin/sh", "-c", _LAUNCHER, "tunnelholder", *_RELAY_ARGS]
    )
    assert calls()[-1]["program"] == "ssh"
    assert calls()[-1]["args"] == [
        "-T",
        "-o",
        "RemoteCommand=none",
        "--",
        target,
        remote,
    ]


def test_example_golden_and_show(th_env, run_th):
    env, home = th_env
    config = load_config(EXAMPLE, env)
    login = _login_name()
    vm = ["127.0.0.1", 2223, login]
    cluster = ["login.example.edu", 22, "alice"]
    office = ["100.64.0.10", 22, "alice"]
    store = ["store.example.org", 22, "alice"]
    assert socket_id(["cluster", cluster]) == "dc3666e7055c"
    expected = GOLDEN.read_text(encoding="utf-8").format(
        HOME=home,
        USER=login,
        VERSION=__version__,
        VM_ID=socket_id(["vm", vm]),
        CLUSTER_VM_ID=socket_id(["cluster-vm", cluster, vm]),
        CLUSTER_OFFICE_ID=socket_id(["cluster-office", cluster, office, vm]),
        OFFICE_VM_ID=socket_id(["office-vm", office, vm]),
        STORE_VM_ID=socket_id(["store-vm", store, vm]),
    )
    assert render_text(config, env) == render_text(config, env) == expected
    assert INCLUDE_LINE == "Include ~/.ssh/config.d/tunnelholder.conf"

    aliases = render(config, env)
    assert [alias.origin for alias in aliases] == [
        AliasOrigin("lima", "vm"),
        AliasOrigin("destination", "cluster", "direct"),
        AliasOrigin("destination", "cluster", "vm"),
        AliasOrigin("destination", "cluster", "office"),
        AliasOrigin("destination", "office", "vm"),
        AliasOrigin("destination", "store", "vm"),
    ]
    config_path = paths.config_path(env)
    config_path.parent.mkdir(parents=True)
    config_path.write_bytes(EXAMPLE.read_bytes())
    before = sorted(home.rglob("*"))
    result = run_th("ssh", "show")
    assert (result.returncode, result.stdout, result.stderr) == (0, expected, "")
    assert sorted(home.rglob("*")) == before


def test_openssh_reads_every_alias(th_env):
    env, home = th_env
    config = load_config(EXAMPLE, env)
    rendered = home / "ssh.conf"
    rendered.write_text(render_text(config, env), encoding="utf-8")
    empty = home / "empty.conf"
    empty.touch()
    default_identities = _ssh_options(env, empty, "cluster")["identityfile"]
    assert default_identities

    paths_by_alias = _socket_paths(config, env)
    assert (
        len(
            {
                paths_by_alias[name]
                for name in ("cluster", "cluster-vm", "cluster-office")
            }
        )
        == 3
    )

    research = home / ".ssh/id_ed25519_research.pub"
    expected = [
        ("vm", "127.0.0.1", _login_name(), 2223, "none", home / ".lima/_config/user"),
        ("cluster", "login.example.edu", "alice", 22, "none", research),
        ("cluster-vm", "login.example.edu", "alice", 22, "vm", research),
        ("cluster-office", "login.example.edu", "alice", 22, "office-vm", research),
        ("office-vm", "100.64.0.10", "alice", 22, "vm", None),
        ("store-vm", "store.example.org", "alice", 22, "vm", None),
    ]
    for alias, host, user, port, jump, identity in expected:
        options = _ssh_options(env, rendered, alias)
        assert options["hostname"] == [host]
        assert options["user"] == [user]
        assert options["port"] == [str(port)]
        assert options.get("proxyjump", ["none"]) == [jump]
        assert options["controlpath"] == [str(paths_by_alias[alias])]
        assert options["identitiesonly"] == ["no" if identity is None else "yes"]
        assert options["identityfile"] == (
            default_identities if identity is None else [str(identity)]
        )


@pytest.mark.parametrize(
    "table,name,changes,expected",
    [
        (
            "destinations",
            "cluster",
            {"user": "guest"},
            {
                "cluster",
                "cluster-vm",
                "cluster-office",
            },
        ),
        (
            "destinations",
            "office",
            {"host": "office.example.org"},
            {
                "office-vm",
                "cluster-office",
            },
        ),
        (
            "holders",
            "vm",
            {"ssh_port": 2224},
            {
                "vm",
                "cluster-vm",
                "cluster-office",
                "office-vm",
                "store-vm",
            },
        ),
    ],
)
def test_socket_paths_change_only_for_affected_routes(
    th_env, table, name, changes, expected
):
    env, _ = th_env
    config = load_config(EXAMPLE, env)
    records = getattr(config, table)
    edited = replace(
        config, **{table: {**records, name: replace(records[name], **changes)}}
    )
    before = _socket_paths(config, env)
    after = _socket_paths(edited, env)
    assert {name for name in before if before[name] != after[name]} == expected


@pytest.mark.parametrize(
    "holder,jumps",
    [
        (Holder("local"), []),
        (Holder("ssh", ssh="alice@office.example.org"), ["alice@office.example.org"]),
    ],
)
def test_local_and_external_jumps(th_env, holder, jumps):
    env, _ = th_env
    config = load_config(EXAMPLE, env)
    config = replace(config, holders={**config.holders, "office": holder})
    alias = next(
        alias for alias in render(config, env) if alias.name == "cluster-office"
    )
    expected = socket_id(["cluster-office", ["login.example.edu", 22, "alice"], *jumps])
    assert alias.socket_path.name == expected
    assert dict(alias.options).get("ProxyJump") == holder.ssh


def test_paths_with_space_and_percent(th_env):
    env, home = th_env
    special_home = home.with_name(home.name[0] + " %")
    special_env = {**env, "HOME": str(special_home)}
    config = load_config(EXAMPLE, special_env)
    aliases = {alias.name: alias for alias in render(config, special_env)}
    rendered = home / "ssh.conf"
    rendered.write_text(render_text(config, special_env), encoding="utf-8")
    for name, key in (
        ("cluster", ".ssh/id_ed25519_research.pub"),
        ("vm", ".lima/_config/user"),
    ):
        options = _ssh_options(env, rendered, name)
        assert options["controlpath"] == [str(aliases[name].socket_path)]
        # OpenSSH dumps the identity path before expanding its tokens.
        assert options["identityfile"] == [str(special_home / key).replace("%", "%%")]
    assert dict(aliases["vm"].options)["UserKnownHostsFile"] == (
        '"'
        + str(paths.ssh_known_hosts_path("vm", special_env)).replace("%", "%%")
        + '"'
    )


def test_key_and_agent_overrides(th_env):
    env, home = th_env
    lima = home / "lima files"
    env = {**env, "LIMA_HOME": str(lima)}
    config = load_config(EXAMPLE, env)
    config = replace(config, ssh=replace(config.ssh, identity_agent="~/.ssh/agent %i"))
    rendered = home / "ssh.conf"
    text = render_text(config, env)
    rendered.write_text(text, encoding="utf-8")
    assert f'IdentityAgent "{home}/.ssh/agent %i"\n' in text
    assert _ssh_options(env, rendered, "cluster")["identityagent"] == [
        f"{home}/.ssh/agent {os.getuid()}"
    ]
    assert _ssh_options(env, rendered, "vm")["identityfile"] == [
        str(lima / "_config/user")
    ]
    fallback = render_text(config, {**env, "LIMA_HOME": "relative"})
    assert f'IdentityFile "{home}/.lima/_config/user"\n' in fallback


def test_agent_home_with_percent(th_env):
    env, home = th_env
    special_home = home.with_name(home.name[0] + "%i")
    special_env = {**env, "HOME": str(special_home)}
    config = load_config(EXAMPLE, special_env)
    config = replace(config, ssh=replace(config.ssh, identity_agent="~/agent-%i"))
    rendered = home / "ssh.conf"
    rendered.write_text(render_text(config, special_env), encoding="utf-8")
    assert _ssh_options(env, rendered, "cluster")["identityagent"] == [
        f"{special_home}/agent-{os.getuid()}"
    ]


def test_user_with_apostrophe(th_env):
    env, home = th_env
    config = load_config(EXAMPLE, env)
    cluster = replace(config.destinations["cluster"], user="o'neil")
    config = replace(config, destinations={**config.destinations, "cluster": cluster})
    rendered = home / "ssh.conf"
    rendered.write_text(render_text(config, env), encoding="utf-8")
    assert _ssh_options(env, rendered, "cluster")["user"] == ["o'neil"]
    assert _ssh_options(env, rendered, "office-vm")["user"] == ["alice"]


def test_show_rejects_a_quote_in_a_path(th_env, run_th):
    env, _ = th_env
    config_path = paths.config_path(env)
    config_path.parent.mkdir(parents=True)
    example = EXAMPLE.read_text(encoding="utf-8")
    config_path.write_text(
        example.replace(
            'file = "~/.ssh/id_ed25519_research"', """file = '~/.ssh/key"name'"""
        ),
        encoding="utf-8",
    )
    result = run_th("ssh", "show")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "IdentityFile" in result.stderr


def test_control_socket_binds_at_config_limit(th_env):
    env, home = th_env
    limit = paths.SOCKET_PATH_MAX
    suffix = "." + "x" * 16
    example_socket = paths.ssh_control_dir(env) / ("0" * 12)
    width = len(home.name) + limit - paths.control_socket_bytes(example_socket)
    while True:
        boundary_home = home.with_name(secrets.token_hex(width)[:width])
        try:
            boundary_home.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue
    try:
        boundary_env = {
            **env,
            "HOME": str(boundary_home),
            "XDG_CONFIG_HOME": str(boundary_home / ".config"),
            "XDG_STATE_HOME": str(boundary_home / ".local/state"),
            "XDG_RUNTIME_DIR": str(boundary_home / "run"),
        }
        (boundary_home / ".tunnelholder-test-home").touch()
        (boundary_home / "run").mkdir()
        config_path = paths.config_path(boundary_env)
        config_path.parent.mkdir(parents=True)
        config_path.write_bytes(EXAMPLE.read_bytes())
        result = run(
            [sys.executable, "-m", "tunnelholder", "config", "check"],
            env=boundary_env,
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        config = load_config(config_path, boundary_env)
        with pytest.raises(ConfigError) as failure:
            load_config(EXAMPLE, {**env, "HOME": f"{boundary_home}x"})
        assert failure.value.problems[0].code == "socket-path-too-long"

        control = render(config, boundary_env)[0].socket_path
        control.parent.mkdir(parents=True)
        temporary = f"{control}{suffix}"
        assert len(os.fsencode(temporary)) == limit
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(temporary)
    finally:
        shutil.rmtree(boundary_home)
