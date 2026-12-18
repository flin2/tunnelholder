import json
import shlex
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from tunnelholder import __version__, cli, paths
from tunnelholder.config import load_config
from tunnelholder.errors import ActionFailed, Problem
from tunnelholder.holder import interface, lima, provision
from tunnelholder.ssh.render import render_text

_LIST = ["list", "--format", "{{.Status}}", "th-vm"]
_START = ["--log-level=warn", "start", "--tty=false", "--timeout=2s", "th-vm"]
_STOP = ["stop", "--tty=false", "th-vm"]
_DELETE = ["delete", "th-vm"]
_SHELL = ["shell", "th-vm", "cat", "/etc/ssh/ssh_host_ed25519_key.pub"]
_PROBE_OPTIONS = [
    "-S",
    "none",
    "-o",
    "ControlMaster=no",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=5",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=2",
]
_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)
_HELLO = shlex.join(
    ["exec", "/bin/sh", "-c", interface._LAUNCHER, "tunnelholder", "agent", "hello"]
)
_HELLO_REPLY = {
    "stdout": json.dumps(
        {"interface": interface.INTERFACE_VERSION, "version": __version__}
    )
}
_VERSIONS = f"TunnelHolder {__version__}, interface {interface.INTERFACE_VERSION}"

_CONFIG = """
default_holder = "vm"

[holder.vm]
kind = "lima"
ssh_port = 2223
start_timeout = "2s"

[holder.office]
kind = "ssh"
ssh = "alice@office.example.org"

[holder.lab]
kind = "local"
"""

_TAILNET = """
[tunnel.tailnet]
kind = "tailscale"

[destination.office]
host = "office.example.org"
tunnel = "tailnet"
routes = ["vm"]
"""


def _ssh_config(env, user=""):
    """Write the generated stanzas where ssh -G reads them, after the user's own."""
    config = load_config(paths.config_path(env), env=env)
    path = paths.ssh_config_path(env)
    path.parent.mkdir(exist_ok=True)
    path.write_text(user + render_text(config, env), encoding="utf-8")


@pytest.fixture(autouse=True)
def configure(th_env):
    env, _ = th_env
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)
    path.write_text(_CONFIG, encoding="utf-8")
    _ssh_config(env)
    return path


def _set_instance(state, initial):
    if initial is not None:
        state.update(
            lambda data: data["instances"].update({"th-vm": {"status": initial}})
        )


def _args(calls, program):
    return [call["args"] for call in calls() if call["program"] == program]


def _ssh_args(calls):
    commands = _args(calls, "ssh")
    return [args[2:] if args[:1] == ["-F"] else args for args in commands]


def _assert_read_only_hello(args, target):
    query, session = args
    assert query == ["-G", "--", target]
    assert session[:2] == ["-T", "-n"]
    assert session[-3:] == ["--", target, _HELLO]
    assert "RemoteCommand=none" in session
    assert "ControlMaster=no" in session


@pytest.mark.parametrize(
    ("verb", "initial", "actions", "probe"),
    [
        ("status", "Stopped", [], False),
        ("status", "Broken", [], False),
        ("status", "Running", [], True),
        ("start", "Stopped", [_START], True),
        ("start", "Running", [], True),
        ("stop", "Running", [_STOP], False),
        ("stop", "Stopped", [], False),
        ("restart", "Running", [_STOP, _START], True),
        ("restart", "Stopped", [_START], True),
    ],
)
def test_holder_verb_by_state(run_th, state, calls, verb, initial, actions, probe):
    _set_instance(state, initial)
    reports_versions = verb == "status" and probe
    replies = {"true": {}}
    if reports_versions:
        replies[_HELLO] = _HELLO_REPLY
    state.update(lambda data: data["hosts"].update(vm=replies))
    result = run_th("holder", verb)
    assert result.returncode == 0, result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST, *actions]
    expected_ssh = [[*_PROBE_OPTIONS, "vm", "true"]] if probe else []
    actual_ssh = _ssh_args(calls)
    if reports_versions:
        assert result.stdout.splitlines() == [
            "vm: Running",
            "vm: reachable",
            f"vm: {_VERSIONS}",
        ]
        _assert_read_only_hello(actual_ssh[1:], "vm")
        actual_ssh = actual_ssh[:1]
    assert actual_ssh == expected_ssh


@pytest.mark.parametrize("initial", [None, "Broken"])
@pytest.mark.parametrize("verb", ["start", "stop", "restart", "delete"])
def test_actions_require_known_state(run_th, state, calls, verb, initial):
    _set_instance(state, initial)
    args = ["vm", "--yes"] if verb == "delete" else []
    result = run_th("holder", verb, *args)
    assert result.returncode == 1
    assert "limactl list th-vm" in result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST]
    assert not _ssh_args(calls)


@pytest.mark.parametrize("failed_list", [False, True])
def test_status_cannot_observe_instance(run_th, state, calls, failed_list):
    if failed_list:
        _set_instance(state, "Running")
        state.update(
            lambda data: data["replies"].update(
                {"limactl list": {"code": 1, "stdout": "Running\n"}}
            )
        )
    result = run_th("holder", "status", "vm")
    assert result.returncode == 1
    assert "limactl list th-vm" in result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST]
    assert not _ssh_args(calls)


@pytest.mark.parametrize(
    ("reply", "names", "expected"),
    [
        ({"code": 1, "stdout": "Running\n"}, "", "unreachable"),
        ({"code": 1}, "th-vm\n", "unreachable"),
        ({"code": 1}, "th-vm-other\n", "missing"),
        ({"code": 1}, None, "unreachable"),
        ({"code": 2}, "", "unreachable"),
        (None, "", "unreachable"),
        ({"stdout": "Starting\n"}, "", "unreachable"),
    ],
)
def test_lima_status_inspection(
    th_env, configure, state, calls, monkeypatch, capsys, reply, names, expected
):
    env, _ = th_env
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    configure.write_text(
        _CONFIG.partition("[holder.office]")[0] + _TAILNET, encoding="utf-8"
    )
    missing = expected == "missing"
    if not missing:
        _set_instance(state, "Running")
    state.update(lambda data: data["replies"].update({"limactl list": reply}))
    real = lima.run

    def run(argv, **options):
        if argv[1:] == _LIST and reply is None:
            raise ActionFailed(Problem("timeout", "Timed out."))
        if argv[1:] == ["list", "--quiet"]:
            assert reply == {"code": 1}
            if names is not None:
                return CompletedProcess(argv, 0, stdout=names)
        return real(argv, **options)

    monkeypatch.setattr(lima, "run", run)
    code = cli.main(["tunnel", "status"])
    detail = capsys.readouterr()
    assert code == (0 if missing else 1), detail
    if missing:
        assert "tailnet on vm: missing" in detail.out
    else:
        assert "limactl list th-vm" in detail.err
    assert not _ssh_args(calls)

    assert cli.main(["status"]) == 0
    plain = capsys.readouterr().out
    assert f"Holder vm: {expected}" in plain
    assert ("th holder create vm" in plain) is missing
    assert ("limactl list th-vm" in plain) is not missing
    assert "th holder start vm" not in plain
    assert cli.main(["status", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["holders"][0]["state"] == expected
    assert data["tunnels"][0]["state"] == "unknown"
    assert all(args[0] in {"-G", "-O"} for args in _ssh_args(calls))


def test_unreachable_running_status_is_read_only(configure, run_th, state, calls):
    configure.write_text(_CONFIG + _TAILNET, encoding="utf-8")
    _set_instance(state, "Running")
    result = run_th("holder", "status", "vm")
    assert result.returncode == 0
    assert "Running" in result.stdout
    assert "unreachable" in result.stdout
    assert _args(calls, "limactl") == [["--version"], _LIST]
    assert _ssh_args(calls) == [[*_PROBE_OPTIONS, "vm", "true"]]
    assert not _args(calls, "rc-service")


@pytest.mark.parametrize("holder", ["office", "lab"])
@pytest.mark.parametrize("verb", ["create", "start", "stop", "restart", "delete"])
def test_actions_reject_non_lima_holders(run_th, calls, verb, holder):
    options = ["--yes"] if verb == "delete" else []
    result = run_th("holder", verb, holder, *options)
    assert result.returncode == 2
    assert "requires a Lima holder" in result.stderr
    assert calls() == []


@pytest.mark.parametrize(
    ("holder", "reachable"),
    [("office", True), ("office", False), ("lab", True)],
)
def test_status_other_holders(run_th, state, calls, holder, reachable):
    if holder == "office" and reachable:
        replies = {"true": {}, _HELLO: _HELLO_REPLY}
        state.update(lambda data: data["hosts"].update({"office.example.org": replies}))
    result = run_th("holder", "status", holder)
    assert result.returncode == 0
    expected = [f"{holder}: {'reachable' if reachable else 'unreachable'}"]
    if reachable:
        expected.append(f"{holder}: {_VERSIONS}")
    assert result.stdout.splitlines() == expected
    assert not _args(calls, "limactl")
    actual_ssh = _ssh_args(calls)
    if holder == "office":
        target = "alice@office.example.org"
        assert actual_ssh[0] == [*_PROBE_OPTIONS, target, "true"]
        if reachable:
            _assert_read_only_hello(actual_ssh[1:], target)
        else:
            assert len(actual_ssh) == 1
    else:
        assert actual_ssh == []


def test_stop_timeout_reads_state_once_and_never_forces(run_th, state, calls):
    _set_instance(state, "Running")
    state.update(
        lambda data: data["replies"].update(
            {"limactl stop": {"wait_for": "stop-completed"}}
        )
    )
    result = run_th("holder", "stop", "vm")
    assert result.returncode == 1
    assert "limactl stop --force th-vm" in result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST, _STOP, _LIST]
    assert state.load()["instances"]["th-vm"]["status"] == "Running"


def test_create_rejects_existing_instance(th_env, run_th, state, calls):
    env, _ = th_env
    _set_instance(state, "Stopped")
    result = run_th("holder", "create", "vm")
    assert result.returncode == 1
    assert "already exists" in result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST]
    assert not paths.state_dir(env).exists()


@pytest.mark.parametrize("old_pin", [False, True])
def test_create_writes_definition_and_pins_host_key(
    th_env, run_th, calls, state, old_pin
):
    env, _ = th_env
    pin = paths.ssh_known_hosts_path("vm", env)
    if old_pin:
        pin.parent.mkdir(parents=True, mode=0o700)
        pin.write_text(
            "# pins\nvm ssh-ed25519 b2xk\nvm,office ssh-ed25519 b2xk\n",
            encoding="utf-8",
        )
    replies = {
        shlex.join(["exec", "/bin/sh", "-c", script]): {"read_stdin": True}
        for script in (
            provision._CHRONY_PROVISION,
            provision._FIREWALL_INSTALL,
            provision._LIMA_INSTALL,
        )
    }
    replies[_HELLO] = _HELLO_REPLY
    state.update(lambda data: data["hosts"].update(vm=replies))
    result = run_th("holder", "create")
    assert result.returncode == 0, result.stderr
    assert f"vm: TunnelHolder {__version__} ready." in result.stdout
    assert ("Replaced the pinned host key" in result.stdout) is old_pin
    # The guest is created and pinned before provisioning reaches it.
    programs = [call["program"] for call in calls() if "-G" not in call["args"]]
    assert programs[:4] == ["limactl"] * 4
    sessions = [
        shlex.split(args[-1])[-1] for args in _ssh_args(calls) if args[0] != "-G"
    ]
    assert sessions[-4:] == [
        provision._CHRONY_PROVISION,
        provision._FIREWALL_INSTALL,
        provision._LIMA_INSTALL,
        "hello",
    ]
    _, _, start, shell = _args(calls, "limactl")
    # Lima's own default wait, not start_timeout, covers a new guest.
    assert start[:-1] == ["--log-level=warn", "start", "--name=th-vm", "--tty=false"]
    definition = Path(start[-1])
    assert definition.parent.resolve() == paths.state_dir(env).resolve()
    assert definition.stat().st_mode & 0o777 == 0o600
    assert "localPort: 2223" in definition.read_text(encoding="utf-8")
    assert shell == _SHELL
    assert state.load()["instances"]["th-vm"]["status"] == "Running"
    preserved = "# pins\noffice ssh-ed25519 b2xk\n" if old_pin else ""
    assert pin.read_text(encoding="utf-8") == f"{preserved}vm {_KEY}\n"
    assert pin.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("step", "error"),
    [
        (
            "start",
            'level=fatal msg="template \\"_images/alpine-3.23.yaml\\" not found"',
        ),
        ("shell", "ssh: connect to host 127.0.0.1 port 2223: Connection refused"),
    ],
)
def test_failed_create_names_delete(th_env, run_th, state, calls, step, error):
    env, _ = th_env
    state.update(
        lambda data: data["replies"].update(
            {f"limactl {step}": {"code": 1, "stderr": f"progress\n{error}\n"}}
        )
    )
    result = run_th("holder", "create", "vm")
    assert result.returncode == 1
    assert f"limactl {step} exited with code 1. progress {error}" in result.stderr
    assert "th holder delete vm" in result.stderr
    assert not paths.ssh_known_hosts_path("vm", env).exists()
    # Nothing reached the guest.
    assert [args for args in _ssh_args(calls) if args[0] != "-G"] == []


def test_create_limits_the_whole_start(th_env, configure, monkeypatch):
    env, _ = th_env
    config = load_config(configure, env=env)
    limits = []
    real = lima.run

    def spy(argv, **kwargs):
        limits.append((argv[1:3], kwargs["timeout"]))
        return real(argv, **kwargs)

    monkeypatch.setattr(lima, "run", spy)
    lima.create_instance(config, "vm", env)
    # The image download and Lima's own 10-minute wait both fall within it.
    assert (["--log-level=warn", "start"], lima._CREATE_TIMEOUT) in limits
    assert lima._CREATE_TIMEOUT > 10 * 60


@pytest.mark.parametrize(
    ("verb", "initial", "operation"),
    [
        ("start", "Stopped", "start"),
        ("stop", "Running", "stop"),
        ("delete", "Stopped", "delete"),
    ],
)
def test_failed_action_shows_limactl_message(
    run_th, state, calls, verb, initial, operation
):
    _set_instance(state, initial)
    state.update(
        lambda data: data["replies"].update(
            {
                f"limactl {operation}": {
                    "code": 1,
                    "stderr": 'first line\nlevel=fatal msg="port 2223 is in use"\n',
                }
            }
        )
    )
    result = run_th("holder", verb, "vm", *(["--yes"] if verb == "delete" else []))
    assert result.returncode == 1
    assert f"limactl {operation} exited with code 1." in result.stderr
    assert 'level=fatal msg="port 2223 is in use"' in result.stderr


@pytest.mark.parametrize("initial", ["Stopped", "Running"])
def test_delete_with_yes_removes_instance_and_host_key(
    th_env, run_th, state, calls, initial
):
    env, _ = th_env
    _set_instance(state, initial)
    pin = paths.ssh_known_hosts_path("vm", env)
    pin.parent.mkdir(parents=True, mode=0o700)
    pin.write_text(f"vm {_KEY}\n", encoding="utf-8")
    sibling = paths.ssh_known_hosts_path("office", env)
    sibling.touch()
    result = run_th("holder", "delete", "vm", "--yes")
    assert result.returncode == 0, result.stderr
    stop = [_STOP] if initial == "Running" else []
    assert _args(calls, "limactl") == [["--version"], _LIST, *stop, _DELETE]
    assert not pin.exists()
    assert sibling.exists()
    assert "th-vm" not in state.load()["instances"]


@pytest.mark.parametrize(("tty", "code"), [(True, 1), (False, 2)])
def test_delete_requires_confirmation(th_env, run_th, state, calls, tty, code):
    env, _ = th_env
    _set_instance(state, "Running")
    pin = paths.ssh_known_hosts_path("vm", env)
    pin.parent.mkdir(parents=True, mode=0o700)
    pin.write_text(f"vm {_KEY}\n", encoding="utf-8")
    result = run_th("holder", "delete", "vm", tty=tty, input="no\n")
    assert result.returncode == code
    assert calls() == []
    assert state.load()["instances"]["th-vm"]["status"] == "Running"
    assert pin.read_text(encoding="utf-8") == f"vm {_KEY}\n"


@pytest.mark.parametrize(
    ("backend", "messages"),
    [
        ("Running", []),
        ("NeedsLogin", ["NeedsLogin", "th tunnel up tailnet --on vm"]),
        ("Stopped", ["Stopped", "th tunnel up tailnet --on vm"]),
        (
            "NeedsMachineAuth",
            ["approval of the device in the tailnet's admin console"],
        ),
    ],
)
def test_start_tailnet(
    configure, run_th, state, calls, loopback_holder, backend, messages
):
    configure.write_text(_CONFIG + _TAILNET, encoding="utf-8")
    loopback_holder("vm")
    _set_instance(state, "Stopped")
    state.update(
        lambda data: data.update(
            backend_state=backend, services={"tailscale": "stopped"}
        )
    )
    result = run_th("holder", "start")
    assert result.returncode == (1 if messages else 0), result.stderr
    for message in messages:
        assert message in result.stderr
    assert _args(calls, "limactl") == [["--version"], _LIST, _START]
    assert _args(calls, "rc-service") == [
        ["tailscale", "status"],
        ["tailscale", "start"],
    ]
    assert _args(calls, "tailscale") == [["status", "--json"]]
    assert _ssh_args(calls)[0] == [*_PROBE_OPTIONS, "vm", "true"]


def test_start_tailnet_refuses_another_machine(th_env, configure, run_th, state, calls):
    env, _ = th_env
    configure.write_text(_CONFIG + _TAILNET, encoding="utf-8")
    # A stanza of the user's own for the alias, read before the generated ones.
    _ssh_config(env, "Host vm\n    HostName office.example.org\n    Port 2202\n\n")
    _set_instance(state, "Running")
    state.update(lambda data: data["hosts"].update(vm={"true": {}}))
    result = run_th("holder", "start")
    assert result.returncode == 1
    assert "SSH alias 'vm' does not reach Lima holder 'vm'" in result.stderr
    assert "th ssh install" in result.stderr
    # Only the read-only probe reached the remote side.
    assert [args for args in _ssh_args(calls) if args[0] != "-G"] == [
        [*_PROBE_OPTIONS, "vm", "true"]
    ]
    assert not _args(calls, "rc-service")


def test_tailnet_transitional_states_wait(
    configure, run_th, state, calls, loopback_holder
):
    configure.write_text(_CONFIG.replace('"2s"', '"7s"') + _TAILNET, encoding="utf-8")
    loopback_holder("vm")
    _set_instance(state, "Running")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"},
            backend_states=["Starting", "NoState", "Running"],
        )
    )
    result = run_th("holder", "start")
    assert result.returncode == 0, result.stderr
    assert _args(calls, "rc-service") == [["tailscale", "status"]]
    assert _args(calls, "tailscale") == [["status", "--json"]] * 3


def test_tailnet_starting_service_and_absent_socket_wait(
    configure, run_th, state, calls, loopback_holder
):
    configure.write_text(_CONFIG.replace('"2s"', '"10s"') + _TAILNET, encoding="utf-8")
    loopback_holder("vm")
    _set_instance(state, "Running")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"},
            backend_state="Running",
            replies={
                # OpenRC starts the enabled service while the guest boots.
                "rc-service tailscale status": [{"code": 8}],
                "tailscale status --json": [
                    {"code": 1, "stderr": "failed to connect to local tailscaled\n"}
                ],
            },
        )
    )
    result = run_th("holder", "start")
    assert result.returncode == 0, result.stderr
    assert _args(calls, "rc-service") == [["tailscale", "status"]] * 2
    assert _args(calls, "tailscale") == [["status", "--json"]] * 2


@pytest.mark.parametrize("version", ["1.9.2", "2.1.1", "2.0.3"])
def test_lima_older_than_floor_has_install_hint(run_th, state, calls, version):
    state.update(
        lambda data: data["replies"].update(
            {"limactl --version": {"stdout": f"limactl version {version}\n"}}
        )
    )
    result = run_th("holder", "status")
    assert result.returncode == 1
    assert f"Lima 2.1.2 or newer is required. Found 'limactl version {version}'" in (
        result.stderr
    )
    assert "Install Lima 2.1.2 or newer" in result.stderr
    assert _args(calls, "limactl") == [["--version"]]


@pytest.mark.parametrize("version", ["2.1.2", "2.2", "v3.0.0"])
def test_lima_at_or_above_floor_is_accepted(run_th, state, calls, version):
    _set_instance(state, "Stopped")
    state.update(
        lambda data: data["replies"].update(
            {"limactl --version": {"stdout": f"limactl version {version}\n"}}
        )
    )
    result = run_th("holder", "status")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "vm: Stopped\n"


def test_limactl_does_not_fall_through_to_path_in_test_mode(th_env, run_th, calls):
    env, home = th_env
    extra_bin = home / "extra-bin"
    extra_bin.mkdir()
    (home / "bin" / "limactl").rename(extra_bin / "limactl")
    env["PATH"] = f"{extra_bin}:{env['PATH']}"
    result = run_th("holder", "status")
    assert result.returncode == 1
    assert "Install Lima 2.1.2 or newer" in result.stderr
    assert calls() == []
