import json
import os
import stat
import subprocess
import sys
import tomllib
from collections import Counter
from importlib.resources import files
from pathlib import Path
from textwrap import dedent

import pytest
from conftest import _test_home

from tunnelholder.config import duration_seconds, load_config, schema
from tunnelholder.errors import ConfigError

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "config.toml"


@pytest.fixture
def config_home(tmp_path):
    if sys.platform == "linux":
        # The working directory also serves as a short spelling of the isolated home.
        yield "/proc/self/cwd"
    elif os.environ.get("TUNNELHOLDER_TEST_BASE"):
        with _test_home() as home:
            yield str(home)
    else:
        yield str(tmp_path)


@pytest.fixture
def config_cli(tmp_path, config_home):
    config = tmp_path / "config" / "tunnelholder" / "config.toml"
    env = {
        "HOME": config_home,
        "TUNNELHOLDER_CONFIG": str(config),
        "PYTHONDONTWRITEBYTECODE": "1",
        **{
            f"XDG_{variable}_HOME": str(tmp_path / variable.lower())
            for variable in ("CACHE", "CONFIG", "DATA", "STATE")
        },
        "XDG_RUNTIME_DIR": str(tmp_path / "runtime"),
    }

    def run(*args, **overrides):
        return subprocess.run(
            [sys.executable, "-m", "tunnelholder", "config", *args],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=tmp_path,
            env={**env, **overrides},
            check=False,
        )

    return config, env, run


def write_config(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(source).lstrip("\n"), encoding="utf-8")


def test_example(config_cli):
    path, env, run = config_cli
    example = EXAMPLE.read_bytes()
    assert files("tunnelholder.config").joinpath("example.toml").read_bytes() == example
    config = load_config(EXAMPLE, env)
    assert config.tunnels["campus"].user is None
    assert config.tunnels["lab"].user == "alice@example.org"
    assert config.destinations["store"].routes == ("vm",)
    result = run("check", "--json", TUNNELHOLDER_CONFIG=str(EXAMPLE))
    assert result.returncode == 0
    assert json.loads(result.stdout)["data"] == {"path": str(EXAMPLE)}


def test_show_round_trip(config_cli):
    path, env, run = config_cli
    source = EXAMPLE.read_text(encoding="utf-8")
    write_config(path, source.replace("id_ed25519_research", r"café\\sock\"et\u007f"))
    result = run("show")
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert "# " not in result.stdout
    sections = [
        line.split(".")[0]
        for line in result.stdout.splitlines()
        if line.startswith("[")
    ]
    assert list(dict.fromkeys(sections)) == [
        "[holder",
        "[tunnel",
        "[destination",
        "[key",
        "[ssh]",
    ]
    copy = path.with_name("shown.toml")
    copy.write_text(result.stdout, encoding="utf-8")
    assert load_config(copy, env) == load_config(path, env)


def test_defaults(config_cli):
    path, env, _ = config_cli
    write_config(
        path,
        """
        [holder.vm]
        kind = "lima"

        [tunnel.campus]
        kind = "anyconnect"
        server = "https://vpn.example.edu:443/group"

        [tunnel.lab]
        kind = "globalprotect"
        server = "vpn.example.org"

        [tunnel.tailnet]
        kind = "tailscale"

        [destination.cluster]
        host = "cluster.example.edu"
        tunnel = "campus"

        [destination.store]
        host = "192.0.2.10"

        [key.login]
        file = "~/.ssh/example"
        """,
    )
    config = load_config(path, env)
    assert config.default_holder == "vm"
    lima = config.holders["vm"]
    assert (lima.cpus, lima.memory, lima.disk, lima.ssh_port, lima.network) == (
        1,
        "1GiB",
        "4GiB",
        2223,
        "user",
    )
    assert lima.start_timeout == "90s"
    assert duration_seconds(lima.start_timeout) == 90
    assert lima.ssh is None
    assert lima.vpn_mode == "system"
    campus = config.tunnels["campus"]
    assert campus.interface == "th-campus"
    assert campus.extra_hosts == ()
    assert campus.client_version is None
    lab = config.tunnels["lab"]
    assert (lab.interface, lab.extra_hosts, lab.user) == ("th-lab", (), None)
    assert (lab.entry, lab.client_os, lab.legacy_tls) == ("portal", "linux", False)
    tailnet = config.tunnels["tailnet"]
    assert (tailnet.device, tailnet.udp_port) == ("{client}-{holder}", 41641)
    assert tailnet.interface is None
    assert config.destinations["cluster"].routes == ("vm",)
    assert config.destinations["store"].routes == ("direct",)
    for destination in config.destinations.values():
        assert (destination.user, destination.port, destination.key) == (None, 22, None)
        assert (destination.master, destination.persist) == (False, "12h")
    assert config.destinations["store"].tunnel is None
    assert config.keys["login"].file == f"{env['HOME']}/.ssh/example"
    assert config.keys["login"].lifetime == "7d"
    assert duration_seconds(config.keys["login"].lifetime) == 7 * 86400
    assert (config.ssh.persist, config.ssh.alive_interval, config.ssh.alive_count) == (
        "12h",
        60,
        10,
    )
    assert config.ssh.identity_agent is None


@pytest.mark.parametrize("credentials", ["client", "holder"])
def test_openvpn_configuration_round_trip(config_cli, credentials):
    path, env, run = config_cli
    explicit_credentials = 'credentials = "holder"' if credentials == "holder" else ""
    write_config(
        path,
        f"""
        [holder.lab]
        kind = "local"

        [tunnel.office]
        kind = "openvpn"
        config = "~/vpn/office.ovpn"
        password_command = ["pass", "show", "vpn"]
        user = "alice@example.org"
        interface = "tun-office"
        extra_hosts = ["office.example.org"]
        {explicit_credentials}
        """,
    )
    tunnel = load_config(path, env).tunnels["office"]
    assert tunnel.config == f"{env['HOME']}/vpn/office.ovpn"
    assert tunnel.server is None
    assert tunnel.credentials == credentials
    assert tunnel.user == "alice@example.org"
    assert tunnel.password_command == ("pass", "show", "vpn")
    assert tunnel.interface == "tun-office"
    assert tunnel.extra_hosts == ("office.example.org",)
    result = run("show")
    assert result.returncode == 0, result.stderr
    shown = tomllib.loads(result.stdout)["tunnel"]["office"]
    assert shown == {
        "kind": "openvpn",
        "config": tunnel.config,
        "password_command": ["pass", "show", "vpn"],
        "user": "alice@example.org",
        "interface": "tun-office",
        "extra_hosts": ["office.example.org"],
        "credentials": credentials,
    }
    write_config(path, result.stdout)
    assert load_config(path, env).tunnels["office"] == tunnel


@pytest.mark.parametrize(
    "kind, fields, field, code",
    [
        ("openvpn", "", "config", "missing-field"),
        ("openvpn", 'server = "vpn.example.org"', "server", "field-for-kind"),
        ("openvpn", 'config = "vpn/office.ovpn"', "config", "invalid-value"),
        ("openvpn", "password_command = []", "password_command", "invalid-value"),
        ("openvpn", 'password_command = [""]', "password_command", "invalid-value"),
        ("openvpn", "password_command = [42]", "password_command", "invalid-type"),
        (
            "openvpn",
            r'password_command = ["pass\u0000test"]',
            "password_command",
            "invalid-value",
        ),
        ("openvpn", 'credentials = "elsewhere"', "credentials", "invalid-value"),
        ("openvpn", 'user = "alice example"', "user", "invalid-value"),
        ("anyconnect", 'config = "/vpn/office.ovpn"', "config", "field-for-kind"),
        ("anyconnect", 'credentials = "client"', "credentials", "field-for-kind"),
        (
            "anyconnect",
            'password_command = ["pass"]',
            "password_command",
            "field-for-kind",
        ),
    ],
)
def test_invalid_openvpn_fields(config_cli, kind, fields, field, code):
    path, env, _ = config_cli
    existing = ""
    if kind == "anyconnect":
        existing = 'server = "vpn.example.org"'
    elif field != "config":
        existing = 'config = "/vpn/office.ovpn"'
    write_config(
        path,
        f"""
        [holder.lab]
        kind = "local"

        [tunnel.office]
        kind = "{kind}"
        {existing}
        {fields}
        """,
    )
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    (problem,) = failure.value.problems
    assert problem.code == code
    assert f"tunnel.office.{field}" in problem.message
    if field == "config" and code == "invalid-value":
        assert (
            problem.fix == 'Write the full path, such as config = "~/vpn/office.ovpn".'
        )


def test_openvpn_fields_are_absent_from_existing_tunnel_kinds(config_cli):
    path, _, run = config_cli
    path.parent.mkdir(parents=True)
    path.write_bytes(EXAMPLE.read_bytes())
    result = run("show")
    assert result.returncode == 0, result.stderr
    for tunnel in tomllib.loads(result.stdout)["tunnel"].values():
        assert {"config", "password_command", "credentials"}.isdisjoint(tunnel)


def test_vpn_mode_defaults_and_show(config_cli):
    path, env, run = config_cli
    write_config(
        path,
        """
        default_holder = "office"

        [holder.office]
        kind = "ssh"
        ssh = "office.example.org"

        [holder.lab]
        kind = "local"

        [holder.vm]
        kind = "lima"
        """,
    )
    config = load_config(path, env)
    assert {holder.vpn_mode for holder in config.holders.values()} == {"system"}
    result = run("show")
    assert result.returncode == 0, result.stderr
    holders = tomllib.loads(result.stdout)["holder"]
    assert {holder["vpn_mode"] for holder in holders.values()} == {"system"}


@pytest.mark.parametrize("mode", ["system", "namespace"])
@pytest.mark.parametrize("kind", ["ssh", "lima"])
def test_remote_vpn_mode_on_darwin(config_cli, mode, kind, monkeypatch):
    path, env, run = config_cli
    ssh = 'ssh = "office.example.org"\n' if kind == "ssh" else ""
    write_config(path, f'[holder.office]\nkind = "{kind}"\n{ssh}vpn_mode = "{mode}"\n')
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        assert load_config(path, env).holders["office"].vpn_mode == mode
    result = run("show")
    assert result.returncode == 0, result.stderr
    assert tomllib.loads(result.stdout)["holder"]["office"]["vpn_mode"] == mode


@pytest.mark.parametrize(
    "kind,mode,code",
    [
        ("local", "other", "invalid-value"),
        ("lima", "other", "invalid-value"),
    ],
)
def test_invalid_vpn_mode(config_cli, kind, mode, code):
    path, env, _ = config_cli
    write_config(path, f'[holder.lab]\nkind = "{kind}"\nvpn_mode = "{mode}"\n')
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    (problem,) = failure.value.problems
    assert problem.code == code


_LOCAL_NAMESPACE = '[holder.lab]\nkind = "local"\nvpn_mode = "namespace"\n'


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="a local namespace-mode holder needs a Linux client",
)
def test_local_namespace_mode_on_linux(config_cli):
    path, env, run = config_cli
    write_config(path, _LOCAL_NAMESPACE)
    assert load_config(path, env).holders["lab"].vpn_mode == "namespace"
    result = run("check")
    assert result.returncode == 0, result.stderr


def test_local_namespace_mode_rejected_on_darwin(config_cli, monkeypatch):
    path, env, _ = config_cli
    write_config(path, _LOCAL_NAMESPACE)
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "darwin")
        with pytest.raises(ConfigError) as failure:
            load_config(path, env)
    (problem,) = failure.value.problems
    assert problem.code == "invalid-value"
    assert problem.message.endswith(
        'holder.lab.vpn_mode: must be "system" on a client that is not Linux'
    )
    assert (
        problem.fix
        == 'Set vpn_mode = "system", or use an ssh holder for namespace mode.'
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="needs a macOS client")
def test_config_check_rejects_local_namespace_mode_on_macos(config_cli):
    path, _, run = config_cli
    write_config(path, _LOCAL_NAMESPACE)
    result = run("check")
    assert result.returncode == 2
    assert 'must be "system" on a client that is not Linux' in result.stderr


def test_reports_fourteen_faults(config_cli):
    path, _, run = config_cli
    write_config(
        path,
        """
        [unrecognized]
        field = "value"

        [holder.vm]
        kind = "lima"
        unexpected = "field"

        [holder.backup]
        kind = "lima"

        [tunnel.typo]
        kind = "anyconect"

        [tunnel.abcdefghijklm]
        kind = "anyconnect"
        server = "vpn.example.edu"

        [tunnel.campus]
        kind = "anyconnect"
        server = "vpn.example.edu"
        user = "alice"

        [tunnel.lab]
        kind = "globalprotect"
        server = "vpn.example.org"
        interface = "abcdefghijklmnop"

        [tunnel.tailnet]
        kind = "tailscale"

        [tunnel.other]
        kind = "tailscale"

        [destination.cluster]
        host = "login.example.edu"
        tunnel = "campuss"
        routes = ["missing"]

        [destination.vm]
        host = "login.example.org"

        [destination.store]
        host = "100.64.0.10"
        tunnel = "tailnet"
        routes = ["vm"]

        [destination.backup]
        host = "100.64.0.11"
        tunnel = "other"
        routes = ["vm"]

        [key.login]
        file = "~/.ssh/example"
        lifetime = "0d"
        """,
    )
    result = run("check", "--json", HOME=str(path.parent / ("h" * 100)))
    assert result.returncode == 2, result.stderr
    assert not result.stderr
    envelope = json.loads(result.stdout)
    assert set(envelope) == {"tunnelholder", "command", "ok", "data", "problems"}
    assert envelope["command"] == "config check"
    assert envelope["ok"] is False
    assert envelope["data"] == {}
    problems = envelope["problems"]
    assert Counter(problem["code"] for problem in problems) == Counter(
        (
            schema.UNKNOWN_TABLE,
            schema.UNKNOWN_KEY,
            schema.INVALID_VALUE,
            schema.INVALID_NAME,
            schema.MISSING_TUNNEL,
            schema.MISSING_HOLDER,
            schema.DUPLICATE_SSH_PORT,
            schema.ALIAS_COLLISION,
            schema.INVALID_INTERFACE,
            schema.MISSING_DEFAULT_HOLDER,
            schema.INVALID_DURATION,
            schema.SOCKET_PATH_TOO_LONG,
            schema.FIELD_FOR_KIND,
            schema.MULTIPLE_TAILNETS,
        )
    )
    assert all(problem["message"].startswith(f"{path}: ") for problem in problems)
    assert any(
        problem["message"]
        == f"{path}: destination.cluster.tunnel: names the missing tunnel 'campuss'"
        for problem in problems
    )


def test_problems_follow_source_order(config_cli):
    path, env, _ = config_cli
    write_config(
        path,
        '''
        holder.vm = { kind = "lima", "bad.flag" = 1 }
        [destination.first]
        host = "256.0.0.1"
        [holder.office]
        kind = "local"
        wrong = """
        [tunnel.fake]
        """
        [[unknown]]
        [destination.last]
        host = "login.example.edu"
        port = false
        routes = ["missing", false]
        ''',
    )
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    assert [problem.code for problem in failure.value.problems] == [
        schema.UNKNOWN_KEY,
        schema.INVALID_HOST,
        schema.UNKNOWN_KEY,
        schema.UNKNOWN_TABLE,
        schema.INVALID_TYPE,
        schema.MISSING_HOLDER,
        schema.INVALID_TYPE,
        schema.MISSING_DEFAULT_HOLDER,
    ]


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("store-vm", "external", "vm -> vm"),
        ("store-office", "store-vm", "vm -> office -> vm"),
        ("alice@login.example.org", "external", None),
        ("external", "store-external", None),
    ],
)
def test_holder_cycles(config_cli, first, second, expected):
    path, env, _ = config_cli
    write_config(
        path,
        f"""
        default_holder = "vm"
        [holder.vm]
        kind = "ssh"
        ssh = "{first}"
        [holder.office]
        kind = "ssh"
        ssh = "{second}"
        [destination.store]
        host = "login.example.org"
        routes = ["vm", "office"]
        """,
    )
    if expected is None:
        load_config(path, env)
    else:
        with pytest.raises(ConfigError) as failure:
            load_config(path, env)
        (problem,) = failure.value.problems
        assert problem.code == schema.HOLDER_CYCLE
        assert expected in problem.message


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("host", '"bad host"', schema.INVALID_HOST),
        ("port", "65536", schema.INVALID_PORT),
        ("persist", '"1.5h"', schema.INVALID_DURATION),
        ("persist", '"7days"', schema.INVALID_DURATION),
        ("persist", '"1h30m"', schema.INVALID_DURATION),
        ("key", '"unknown"', schema.MISSING_KEY),
        ("routes", "[]", schema.INVALID_VALUE),
    ],
)
def test_destination_values(config_cli, field, value, code):
    path, env, _ = config_cli
    host = 'host = "login.example.org"\n' if field != "host" else ""
    write_config(path, f"[destination.store]\n{host}{field} = {value}\n")
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    assert [problem.code for problem in failure.value.problems] == [code]


@pytest.mark.parametrize(
    ("source", "location"),
    [
        (
            '[holder.office]\nkind = "ssh"\nssh = "ssh alice@office"\n',
            "holder.office.ssh",
        ),
        ("[ssh]\nalive_interval = -1\n", "ssh.alive_interval"),
        ('[key.login]\nfile = ""\n', "key.login.file"),
        ('[key.login]\nfile = ".ssh/id"\n', "key.login.file"),
        ('[key.login]\nfile = "$HOME/.ssh/id"\n', "key.login.file"),
        ('[key.login]\nfile = "~alice/.ssh/id"\n', "key.login.file"),
        (
            '[destination.c]\nhost = "c.example.org"\nuser = "alice smith"\n',
            "destination.c.user",
        ),
        ('[ssh]\nidentity_agent = ""\n', "ssh.identity_agent"),
        ('[ssh]\nidentity_agent = "~/Library/Group Containers/agent.sock"\n', None),
    ],
)
def test_other_values(config_cli, source, location):
    path, env, _ = config_cli
    write_config(path, source)
    if location is None:
        load_config(path, env)
        return
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    (problem,) = failure.value.problems
    assert problem.code == schema.INVALID_VALUE
    assert f": {location}: " in problem.message


@pytest.mark.parametrize(
    ("old", "new", "location", "code"),
    [
        ('"office-vm"', '"guest@office-vm"', "holder.office.ssh", schema.INVALID_VALUE),
        ('"office-vm"', '"OFFICE-VM"', "holder.office.ssh", schema.INVALID_VALUE),
        ('"office-vm"', '"alice@bastion.example.org"', None, None),
        ('"office-vm"', '"ssh://office-vm"', "holder.office.ssh", schema.INVALID_VALUE),
        ('"office-vm"', '"none"', "holder.office.ssh", schema.INVALID_VALUE),
        ('"office-vm"', '"office-vm:2222"', "holder.office.ssh", schema.INVALID_VALUE),
        (
            '"office-vm"',
            '"bastion.example.org,office-vm"',
            "holder.office.ssh",
            schema.INVALID_VALUE,
        ),
        (
            "[holder.office]",
            '[holder.none]\nkind = "local"\n\n[holder.office]',
            "holder.none",
            schema.INVALID_NAME,
        ),
        ('"12h"', '"99999d"', "ssh.persist", schema.INVALID_DURATION),
        ('"12h"', '"24855d"', None, None),
    ],
)
def test_example_edits(config_cli, old, new, location, code):
    path, env, _ = config_cli
    source = EXAMPLE.read_text(encoding="utf-8")
    assert source.count(old) == 1
    write_config(path, source.replace(old, new))
    if location is None:
        load_config(path, env)
        return
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    (problem,) = failure.value.problems
    assert problem.code == code
    assert f": {location}: " in problem.message


def test_socket_path_limit(config_cli):
    path, _, _ = config_cli
    write_config(path, "")
    # sun_path holds 104 bytes on macOS and 108 on Linux, its terminating NUL included.
    limit = 103 if sys.platform == "darwin" else 107
    socket = "/.ssh/tunnelholder/cm/" + "0" * 12
    home = "/" + "h" * (limit - len(socket) - 17 - 1)
    assert len(home + socket) + 17 == limit
    load_config(path, {"HOME": home})
    with pytest.raises(ConfigError) as failure:
        load_config(path, {"HOME": home + "h"})
    assert [problem.code for problem in failure.value.problems] == [
        schema.SOCKET_PATH_TOO_LONG
    ]


def test_missing_holder_for_default_route(config_cli):
    path, env, _ = config_cli
    write_config(
        path,
        """
        [tunnel.campus]
        kind = "anyconnect"
        server = "vpn.example.edu"
        [destination.store]
        host = "login.example.org"
        tunnel = "campus"
        """,
    )
    with pytest.raises(ConfigError) as failure:
        load_config(path, env)
    assert [problem.code for problem in failure.value.problems] == [
        schema.MISSING_DEFAULT_HOLDER,
    ]


def test_missing_and_malformed_config(config_cli):
    path, _, run = config_cli
    missing = run("check", "--json")
    assert missing.returncode == 2
    (problem,) = json.loads(missing.stdout)["problems"]
    assert problem["code"] == schema.MISSING_CONFIG
    assert "th config init" in problem["fix"]
    write_config(path, '[ssh]\npersist = "12h"\nwrong = [')
    malformed = run("check", "--json")
    assert malformed.returncode == 2
    (problem,) = json.loads(malformed.stdout)["problems"]
    assert problem["code"] == schema.TOML_SYNTAX
    assert "line 3, column 10" in problem["message"]


def test_init_permissions_and_existing_file(config_cli):
    path, _, run = config_cli
    path.parent.parent.mkdir(mode=0o755)
    existing_mode = stat.S_IMODE(path.parent.parent.stat().st_mode)
    result = run("init")
    assert result.returncode == 0, result.stderr
    assert path.read_bytes() == EXAMPLE.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.parent.parent.stat().st_mode) == existing_mode
    path.write_text("# Existing configuration\n")
    result = run("init")
    assert result.returncode == 1, result.stderr
    assert "already exists" in result.stderr
    assert path.read_text() == "# Existing configuration\n"


def test_init_refuses_dangling_symlink(config_cli):
    path, _, run = config_cli
    path.parent.mkdir(parents=True)
    target = path.with_name("missing.toml")
    path.symlink_to(target)
    result = run("init")
    assert result.returncode == 1, result.stderr
    assert "already exists" in result.stderr
    assert path.is_symlink()
    assert not target.exists()


def test_path_reports_existence(config_cli):
    path, _, run = config_cli
    result = run("path")
    assert result.returncode == 0
    assert result.stdout.strip() == f"{path} (missing)"
    write_config(path, "# Existing configuration")
    result = run("path")
    assert result.returncode == 0
    assert result.stdout.strip() == f"{path} (exists)"
