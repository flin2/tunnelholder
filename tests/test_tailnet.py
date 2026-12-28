import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
from functools import partial
from importlib.resources import files
from types import SimpleNamespace

import pytest

from tunnelholder import paths, run
from tunnelholder.config import duration_seconds, load_config
from tunnelholder.holder import commands, interface, provision
from tunnelholder.ssh.render import render_text
from tunnelholder.tunnel import handoff, tailscale

_CONFIG = """
default_holder = "vm"

[holder.vm]
kind = "lima"
ssh_port = 2223
start_timeout = "{timeout}"

[holder.office]
kind = "ssh"
ssh = "alice@office.example.org"

[holder.lab]
kind = "local"

[tunnel.tailnet]
kind = "tailscale"
device = "{{client}}-{{holder}}"
"""
_UPDATER = "/usr/local/sbin/tunnelholder-tailscale-update"
_LOGIN = "https://login.example.org/enroll"
# A second tailnet, expected on another holder, as OP-17 allows.
_OTHER = """
[tunnel.other]
kind = "tailscale"
device = "other-{holder}"

[destination.desk]
host = "100.64.0.9"
port = 22
tunnel = "other"
routes = ["office"]
"""


@pytest.fixture
def configure(th_env):
    env, _ = th_env
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)

    def write(holder="vm", hosts=("100.64.0.2",), timeout="3s", extra=""):
        config = _CONFIG.format(timeout=timeout) + extra
        for index, host in enumerate(hosts):
            config += f"""
[destination.lab-{index}]
host = "{host}"
port = 2222
tunnel = "tailnet"
routes = ["{holder}"]
"""
        path.write_text(config, encoding="utf-8")
        configured = load_config(path, env=env)
        ssh_config = paths.ssh_config_path(env)
        ssh_config.parent.mkdir(mode=0o700, exist_ok=True)
        ssh_config.write_text(render_text(configured, env), encoding="utf-8")
        return configured

    return write


def _args(calls, program):
    return [call["args"] for call in calls() if call["program"] == program]


def _sessions(calls):
    return [
        (args, shlex.split(args[-1]))
        for args in _args(calls, "ssh")
        if "-G" not in args
    ]


def test_refused_lima_request(configure, loopback_holder, th_env, state, run_th):
    config = configure()
    loopback_holder("vm")
    env, _ = th_env
    command = interface.session_args(config, "vm", "request", env=env)[-1]
    state.update(lambda data: data["hosts"]["vm"].update({command: {"code": 255}}))
    result = run_th("tunnel", "up", "tailnet")
    assert result.returncode == 1
    assert result.stderr.splitlines() == [
        "error: The holder refused the tunnel request."
    ]


@pytest.mark.parametrize("backend", ["NeedsLogin", "Stopped"])
def test_enrollment_on_start_terminal(
    configure, loopback_holder, state, run_th, calls, backend
):
    configure()
    remote = loopback_holder("vm")
    state.update(
        lambda data: data.update(
            backend_state=backend,
            services={"tailscale": "stopped"},
            replies={"tailscale up": {"stderr": f"{_LOGIN}\n"}},
        )
    )
    result = run_th("tunnel", "up", "tailnet", tty=True)
    assert result.returncode == 0, result.stdout
    assert _LOGIN in result.stdout
    assert "'tailnet' is up, traffic not confirmed." in result.stdout
    assert "No TCP response from 100.64.0.2:2222" in result.stdout
    client = re.sub(r"[^a-z0-9-]", "-", socket.gethostname().partition(".")[0].lower())
    enrollment = [
        "up",
        f"--hostname={client}-vm",
        "--accept-dns=false",
        "--accept-routes=false",
        "--advertise-routes=",
        "--advertise-exit-node=false",
        "--exit-node=",
        "--ssh=false",
    ]
    assert _args(calls, "tailscale") == [["status", "--json"], enrollment]
    assert _args(calls, "sudo")[-1] == ["-n", "tailscale", *enrollment]
    assert _args(calls, "rc-service") == [
        ["tailscale", "status"],
        ["tailscale", "start"],
    ]
    assert all(
        call["home"] == str(remote)
        for call in calls()
        if call["program"] in {"tailscale", "rc-service", "sudo"}
    )
    sessions = _sessions(calls)
    assert [words[6] for _, words in sessions] == ["hello", "request", "start"]
    assert ["-t" in args for args, _ in sessions] == [False, False, True]


@pytest.mark.parametrize(
    "initial", [["Running"], [None, "Starting", "NoState", "Running"]]
)
def test_running_and_waiting(configure, loopback_holder, state, run_th, calls, initial):
    configure(timeout="5s")
    loopback_holder("vm")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"}, backend_states=initial
        )
    )
    result = run_th("tunnel", "up", "tailnet")
    assert result.returncode == 0, result.stderr
    assert _args(calls, "rc-service") == [["tailscale", "status"]]
    assert _args(calls, "tailscale") == [["status", "--json"]] * len(initial)


def test_configured_start_timeout(configure, loopback_holder, state, run_th, calls):
    configure(timeout="1s")
    loopback_holder("vm")
    state.update(
        lambda data: data.update(
            backend_state="Starting", services={"tailscale": "stopped"}
        )
    )
    result = run_th("tunnel", "up", "tailnet")
    assert result.returncode == 1, result.stderr
    assert result.stderr.splitlines() == ["error: Tailscale did not become ready."]
    assert _args(calls, "tailscale") == [["status", "--json"]]


@pytest.mark.parametrize(("service", "code"), [(8, 0), (32, 1)])
def test_starting_service_and_absent_socket(
    configure, loopback_holder, state, run_th, calls, service, code
):
    configure(timeout="5s")
    loopback_holder("vm")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"},
            backend_state="Running",
            replies={
                # OpenRC's starting (8) during boot, or crashed (32).
                "rc-service tailscale status": [{"code": service}],
                "tailscale status --json": [
                    {"code": 1, "stderr": "failed to connect to local tailscaled\n"}
                ],
            },
        )
    )
    result = run_th("tunnel", "up", "tailnet")
    assert result.returncode == code, result.stderr
    if code:
        assert result.stderr.splitlines() == [
            "error: Could not check or start Tailscale on the holder.",
            "On the holder, run sudo rc-service tailscale status. "
            "If Tailscale is not installed there, "
            "run th holder provision HOLDER on the client.",
        ]
        assert _args(calls, "rc-service") == [["tailscale", "status"]]
        assert not _args(calls, "tailscale")
    else:
        assert _args(calls, "rc-service") == [["tailscale", "status"]] * 2
        assert _args(calls, "tailscale") == [["status", "--json"]] * 2


@pytest.mark.parametrize("holder", ["vm", "office"])
def test_device_awaiting_approval(
    configure, loopback_holder, state, run_th, calls, holder
):
    configure(holder)
    loopback_holder("vm" if holder == "vm" else "office.example.org")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"}, backend_state="NeedsMachineAuth"
        )
    )
    result = run_th("tunnel", "up", "tailnet", "--on", holder)
    assert result.returncode == 1
    assert result.stderr.count("error: ") == 1
    assert "is waiting for approval of device" in result.stderr
    assert "in the tailnet's admin console" in result.stderr
    assert "th tunnel status tailnet" in result.stderr
    assert _args(calls, "tailscale") == [["status", "--json"]]


@pytest.mark.parametrize(("timeout", "enroll"), [("5s", 600), ("15m", 900)])
def test_enrollment_time_limits(
    configure, th_env, loopback_holder, state, monkeypatch, timeout, enroll
):
    config = configure(hosts=(), timeout=timeout)
    env, _ = th_env
    loopback_holder("vm")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"}, backend_state="NeedsLogin"
        )
    )
    seconds = duration_seconds(timeout)
    limits = []
    real_run = run.run

    def spy_run(argv, **kwargs):
        limits.append((list(argv), kwargs["timeout"]))
        return real_run(argv, **kwargs)

    def spy_session(config, holder, verb, *args, **kwargs):
        limits.append(([verb], kwargs["timeout"]))
        return 0

    monkeypatch.setattr(run, "run", spy_run)
    monkeypatch.setattr(handoff, "run_terminal_session", spy_session)
    assert tailscale.client_start(config, "tailnet", "vm", replace=False, env=env) == 0
    # The holder's side, run on the client's stand-ins without a stored request.
    monkeypatch.setattr(interface, "mark_request", lambda *args: None)
    tailscale.holder_start(
        "0" * 24,
        interface.build_definition(config, "tailnet", "vm"),
        {**env, tailscale.START_TIMEOUT_ENV: str(seconds)},
    )
    assert [
        (argv[:4], limit)
        for argv, limit in limits
        if argv == ["start"] or argv[2:4] == ["tailscale", "up"]
    ] == [
        (["start"], seconds + enroll + 60),
        (["sudo", "-n", "tailscale", "up"], enroll),
    ]


def test_hangup_during_status_cleanup(th_env, monkeypatch):
    env, _ = th_env
    release = subprocess.Popen.__del__

    def disconnect(child):
        release(child)
        signal.raise_signal(signal.SIGHUP)

    with pytest.raises(handoff._Cancelled), handoff._operation() as (cancel, _):
        with monkeypatch.context() as patch:
            patch.setattr(subprocess.Popen, "__del__", disconnect)
            tailscale._status(env, runner=partial(tailscale._pending_command, cancel))


def test_disconnected_start_removes_request(
    configure, th_env, loopback_holder, state, calls
):
    configure(timeout="10s")
    env, client_home = th_env
    home = loopback_holder("vm")
    state.update(
        lambda data: data.update(
            backend_state="Starting", services={"tailscale": "stopped"}
        )
    )
    client = """
from pathlib import Path
from tunnelholder.cli import main
from tunnelholder.tunnel import handoff

session = handoff._session
def record(*args, **kwargs):
    child = session(*args, **kwargs)
    Path.home().joinpath("start.pid").write_text(str(child.pid))
    return child

handoff._session = record
raise SystemExit(main(["tunnel", "up", "tailnet"]))
"""
    with subprocess.Popen(
        [sys.executable, "-c", client],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as start:
        try:
            deadline = time.monotonic() + 5
            while not _args(calls, "tailscale"):
                assert start.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.01)
            os.kill(int((client_home / "start.pid").read_text()), signal.SIGHUP)
            _, error = start.communicate(timeout=5)
        finally:
            if start.poll() is None:
                start.kill()
    assert start.returncode == 1
    assert error.splitlines() == ["error: Tunnel start interrupted."]
    assert not list((home / "run/tunnelholder/requests").glob("*.json"))


def test_report_paths_and_probes(
    configure, th_env, loopback_holder, state, run_th, calls
):
    hosts = ["100.64.0.2", "100.64.0.3", "lab.example.org", "100.64.0.5", "100.64.0.6"]
    config = configure(hosts=hosts)
    env, _ = th_env
    loopback_holder("vm")
    fixture = {
        "BackendState": "Running",
        "Self": {"HostName": "alice-vm"},
        "Peer": {
            "nodekey:direct": {
                "Active": True,
                "TailscaleIPs": [hosts[0]],
                "CurAddr": "192.0.2.1:41641",
                "Relay": "nyc",
            },
            "nodekey:peer": {
                "Active": True,
                "TailscaleIPs": [hosts[1]],
                "PeerRelay": "100.64.0.1:41641:vni:1",
                "Relay": "nyc",
            },
            "nodekey:relay": {
                "Active": True,
                "DNSName": "Lab.Example.Org.",
                "Relay": "nyc",
            },
            "nodekey:inactive": {
                "Active": False,
                "TailscaleIPs": [hosts[3]],
                "Relay": "nyc",
            },
        },
    }
    state.update(lambda data: data.update(tailscale_status=fixture))
    code, reply = interface.run_session(
        config,
        "vm",
        "report",
        payload={
            "interface": interface.INTERFACE_VERSION,
            "sections": ["tailnet", "probes"],
            "context": None,
            "tunnels": ["tailnet"],
            "hosts": hosts,
            "probes": [[host, 2222] for host in hosts],
        },
        read_only=True,
        env=env,
    )
    expected = dict(
        zip(
            hosts,
            ["direct", "peer relay", "relay (nyc)", "unknown", "unknown"],
            strict=True,
        )
    )
    assert (code, reply["tailnet"]) == (
        0,
        {
            "service": "running",
            "backend_state": "Running",
            "device": "alice-vm",
            "paths": expected,
        },
    )
    assert reply["probes"] == [
        {"host": host, "port": 2222, "ok": False} for host in hosts
    ]
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Running"}})
    )
    result = run_th("tunnel", "status", "tailnet")
    assert result.returncode == 0, result.stderr
    assert "Running, alice-vm, traffic not confirmed" in result.stdout
    for host, path in expected.items():
        assert f"{host}: {path}" in result.stdout
    assert _args(calls, "tailscale") == [["status", "--json"]] * 2
    assert not _args(calls, "rc-service")
    assert not _args(calls, "sudo")
    assert all("ControlMaster=no" in args for args, _ in _sessions(calls))


def test_report_machine_names(configure, th_env, loopback_holder, state):
    config = configure(hosts=())
    env, _ = th_env
    loopback_holder("vm")
    # Two devices with the OS host name lab get the machine names lab and lab-1.
    peers = {
        "nodekey:first": {
            "Active": True,
            "HostName": "lab",
            "DNSName": "lab.example.org.",
            "TailscaleIPs": ["100.64.0.7"],
            "CurAddr": "192.0.2.7:41641",
            "Relay": "nyc",
        },
        "nodekey:second": {
            "Active": True,
            "HostName": "lab",
            "DNSName": "lab-1.example.org.",
            "TailscaleIPs": ["100.64.0.8"],
            "Relay": "nyc",
        },
    }
    fixture = {
        "BackendState": "Running",
        "Self": {"HostName": "desk", "DNSName": "desk-1.example.org."},
        "Peer": peers,
    }
    state.update(lambda data: data.update(tailscale_status=fixture))
    hosts = ["lab", "lab-1", "lab.example.org", "LAB-1.example.org."]
    code, reply = interface.run_session(
        config,
        "vm",
        "report",
        payload={
            "interface": interface.INTERFACE_VERSION,
            "sections": ["tailnet"],
            "context": None,
            "tunnels": ["tailnet"],
            "hosts": hosts,
            "probes": [],
        },
        read_only=True,
        env=env,
    )
    assert code == 0
    assert reply["tailnet"]["device"] == "desk-1"
    assert reply["tailnet"]["paths"] == dict(
        zip(hosts, ["direct", "relay (nyc)"] * 2, strict=True)
    )
    # A shared device from another tailnet makes the short name lab ambiguous.
    peers["nodekey:shared"] = {
        "Active": True,
        "DNSName": "lab.example.edu.",
        "Relay": "fra",
    }
    state.update(lambda data: data.update(tailscale_status=fixture))
    assert tailscale.report_tailnet(["lab", "lab-1"], env)["paths"] == {
        "lab": "unknown",
        "lab-1": "relay (nyc)",
    }


def test_status_needs_login(configure, loopback_holder, state, run_th, calls):
    configure()
    loopback_holder("vm")
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Running"}})
    )
    state.update(lambda data: data.update(backend_state="NeedsLogin"))
    result = run_th("tunnel", "status", "tailnet")
    assert result.returncode == 0, result.stderr
    assert "NeedsLogin" in result.stdout
    assert _args(calls, "tailscale") == [["status", "--json"]]
    assert not _args(calls, "rc-service")


def test_status_unavailable(configure, loopback_holder, state, run_th):
    configure()
    loopback_holder("vm")
    state.update(
        lambda data: data["instances"].update({"th-vm": {"status": "Running"}})
    )
    state.update(
        lambda data: data["replies"].update({"tailscale status --json": {"code": 1}})
    )
    result = run_th("tunnel", "status", "tailnet")
    assert result.returncode == 1
    assert "Tailscale status unavailable" in result.stdout


def test_status_unreachable_holder(configure, run_th, calls):
    # The SSH stand-in exits 255 for office, which is not looped back.
    configure("office")
    result = run_th("tunnel", "status", "tailnet")
    assert result.returncode == 0, result.stderr
    assert "tailnet on office: unreachable" in result.stdout
    assert not _args(calls, "tailscale")


@pytest.mark.parametrize(
    ("args", "holder", "expected"),
    [
        (["down", "other"], "vm", "tailnet"),
        (["up", "other"], "vm", "tailnet"),
        (["up", "other", "--on", "vm"], "vm", "tailnet"),
        (["down", "tailnet", "--on", "office"], "office", "other"),
    ],
)
def test_other_expected_tailnet_refused(
    configure, loopback_holder, state, run_th, calls, args, holder, expected
):
    configure(extra=_OTHER)
    loopback_holder("vm")
    loopback_holder("office.example.org")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"}, backend_state="Running"
        )
    )
    result = run_th("tunnel", *args)
    assert result.returncode == 2
    assert f"Holder {holder!r} is expected to carry tailnet {expected!r}" in (
        result.stderr
    )
    assert not calls()


@pytest.mark.parametrize("holder", ["office", "lab"])
def test_tailnet_ad_hoc_or_expected_holder(
    configure, loopback_holder, state, run_th, calls, holder
):
    configure(extra=_OTHER)
    loopback_holder("office.example.org")
    state.update(lambda data: data.update(backend_state="Running"))
    result = run_th("tunnel", "up", "other", "--on", holder)
    assert result.returncode == 0, result.stderr
    assert _args(calls, "tailscale") == [["status", "--json"]]


@pytest.mark.parametrize("holder", ["office", "lab"])
@pytest.mark.parametrize("backend", ["Running", "NeedsLogin"])
def test_user_managed_tailnet(
    configure, loopback_holder, state, run_th, calls, holder, backend
):
    configure(holder)
    if holder == "office":
        loopback_holder("office.example.org")
    state.update(lambda data: data.update(backend_state=backend))
    up = run_th("tunnel", "up", "tailnet", "--on", holder)
    if backend == "Running":
        assert up.returncode == 0, up.stderr
    else:
        assert up.returncode == 1
        assert up.stderr.count("error: ") == 1
        assert "On the holder, run sudo tailscale up" in up.stderr
    down = run_th("tunnel", "down", "tailnet", "--on", holder)
    assert down.returncode == 2
    assert down.stderr.count("error: ") == 1
    assert "On the holder, run sudo tailscale down" in down.stderr
    update = run_th("holder", "update", holder)
    assert update.returncode == 0, update.stderr
    assert "Tailscale 1.2.3" in update.stdout
    assert _args(calls, "tailscale") == [["status", "--json"], ["version"]]
    assert not _args(calls, "rc-service")
    assert not _args(calls, "sudo")


@pytest.mark.parametrize("code", [0, 1])
def test_lima_down_keeps_enrollment(
    configure, loopback_holder, state, run_th, calls, code
):
    configure()
    loopback_holder("vm")
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"},
            tailscale_status={
                "BackendState": "Running",
                "Self": {"HostName": "alice-vm"},
            },
        )
    )
    if code:
        state.update(
            lambda data: data["replies"].update({"tailscale down": {"code": code}})
        )
    result = run_th("tunnel", "down", "tailnet", tty=True)
    assert result.returncode == code, result.stdout
    if code:
        assert result.stdout.splitlines() == [
            "error: Program 'sudo' exited with code 1."
        ]
    ((args, words),) = _sessions(calls)
    assert words[-4:] == ["agent", "stop", "tailnet", "tailscale"]
    assert "-t" in args
    assert _args(calls, "tailscale") == [["down"]]
    assert not _args(calls, "rc-service")
    assert state.load()["tailscale_status"] == {
        "BackendState": "Running" if code else "Stopped",
        "Self": {"HostName": "alice-vm"},
    }


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("Installed official Tailscale 1.2.3 (amd64).", 0),
        ("Official Tailscale 1.2.3 is already installed.", 0),
        ("Service startup failed; restored version 1.2.2.", 1),
    ],
)
def test_holder_update_reports_updater_result(
    configure, loopback_holder, run_th, calls, message, code
):
    configure(hosts=())
    home = loopback_holder("vm")
    updater = home / _UPDATER.lstrip("/")
    updater.parent.mkdir(parents=True)
    redirect = " >&2" if code else ""
    updater.write_text(
        f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(message)}{redirect}\nexit {code}\n",
        encoding="utf-8",
    )
    updater.chmod(0o700)
    result = run_th("holder", "update")
    assert result.returncode == code
    assert message in (result.stderr if code else result.stdout)
    assert _args(calls, "sudo") == [["-n", _UPDATER]]
    assert _args(calls, "tailscale") == [["version"]]


def test_updater_time_limit(configure, th_env, loopback_holder, monkeypatch):
    config = configure(hosts=())
    env, _ = th_env
    home = loopback_holder("vm")
    updater = home / _UPDATER.lstrip("/")
    updater.parent.mkdir(parents=True)
    updater.write_text("#!/bin/sh\necho 'Tailscale is current.'\n", encoding="utf-8")
    updater.chmod(0o700)
    limits = {}
    real = run.run

    def spy(argv, **kwargs):
        if argv[0] == "ssh" and argv[-1].startswith("exec "):
            limits[shlex.split(argv[-1])[-1]] = kwargs["timeout"]
        return real(argv, **kwargs)

    monkeypatch.setattr(run, "run", spy)
    commands._update_tailnet(SimpleNamespace(config=config, env=env), "vm")
    # Each of the updater's three fetches may make four 180-second attempts.
    assert commands.UPDATER_TIMEOUT > 3 * 4 * 180
    assert limits == {
        "tailscale version": 180,
        f"sudo -n {_UPDATER}": commands.UPDATER_TIMEOUT,
    }


def test_holder_update_skips_missing_tailscale(
    configure, loopback_holder, run_th, calls
):
    # No tailnet is expected on vm, so nothing installs Tailscale there.
    configure(hosts=())
    home = loopback_holder("vm")
    (home / "bin/tailscale").unlink()
    result = run_th("holder", "update")
    assert result.returncode == 0, result.stderr
    assert "Tailscale is not installed" in result.stdout
    assert not _args(calls, "sudo")


def test_holder_update_installs_expected_tailnet(
    configure, loopback_holder, state, run_th, calls
):
    configure()
    home = loopback_holder("vm")
    for tool in ("chmod", "mkdir", "mktemp", "mv", "rm", "tee"):
        (home / "bin" / tool).symlink_to(shutil.which(tool))
    # The guest's updater would download: its two runs are answered here.
    enable = shlex.join(["exec", "/bin/sh", "-c", provision._TAILSCALE_ENABLE])
    update = shlex.join(["exec", "/bin/sh", "-c", f"sudo -n {_UPDATER}"])
    current = "Official Tailscale 1.2.3 is already installed.\n"
    state.update(
        lambda data: data["hosts"]["vm"].update(
            {enable: {}, update: {"stdout": current}}
        )
    )
    result = run_th("holder", "update")
    assert result.returncode == 0, result.stderr
    assert current.strip() in result.stdout
    service = home / "etc/init.d/tailscale"
    assert "--port=41641 " in service.read_text(encoding="utf-8")
    assert service.stat().st_mode & 0o777 == 0o755
    guest = files("tunnelholder.guest")
    updater = home / _UPDATER.lstrip("/")
    assert updater.read_bytes() == guest.joinpath("tailscale-update").read_bytes()
    assert [words[-1] for _, words in _sessions(calls)] == [
        "hello",
        provision._file_install("/etc/init.d/tailscale", "755"),
        provision._file_install(_UPDATER, "755"),
        provision._TAILSCALE_ENABLE,
        "tailscale version",
        f"sudo -n {_UPDATER}",
    ]
