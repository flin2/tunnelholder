import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from standins.driver import install

from tunnelholder import __version__
from tunnelholder.tunnel import openvpn, ovpn_mgmt


@pytest.fixture
def invoke(th_env):
    env, _ = th_env

    def run(*args, input=None, **extra_env):
        return subprocess.run(
            args,
            env={**env, **extra_env},
            input=input,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    return run


def test_fixture_home_and_cli(th_env, run_th):
    env, home = th_env
    assert re.fullmatch("[a-z0-9]{6}", home.name)
    assert (home / ".tunnelholder-test-home").is_file()
    assert env["PATH"] == f"{home / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin"
    assert env["TUNNELHOLDER_TEST"] == "1"
    for name, path in env.items():
        if name.startswith("XDG_"):
            assert path.startswith(f"{home}/")
    for tty in (False, True):
        result = run_th("--version", tty=tty)
        assert result.returncode == 0
        assert result.stdout == f"tunnelholder {__version__}\n"


def test_ssh_scripted_reply_and_calls(th_env, state, calls, invoke):
    _, home = th_env
    reply = {
        "stdout": "answer\n",
        "stderr": "note\n",
        "code": 7,
        "read_stdin": True,
    }
    state.update(lambda data: data["hosts"].update(vm={"test read": reply}))
    result = invoke(
        "ssh", "-p", "2200", "alice@vm", "test", "read", input="test input\n"
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        7,
        "answer\n",
        "note\n",
    )
    assert invoke("ssh", "office", "test", "read").returncode == 255
    assert calls() == [
        {
            "program": "ssh",
            "args": ["-p", "2200", "alice@vm", "test", "read"],
            "home": str(home),
            "stdin": "test input\n",
        },
        {"program": "ssh", "args": ["office", "test", "read"], "home": str(home)},
    ]


def test_ssh_reply_in_another_encoding(th_env, state):
    env, _ = th_env
    reply = {"stdout": "Accès\n", "stderr": "réservé\n", "encoding": "latin-1"}
    state.update(lambda data: data["hosts"].update(vm={"true": reply}))
    result = subprocess.run(
        ["ssh", "vm", "true"], env=env, capture_output=True, timeout=10, check=False
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        0,
        b"Acc\xe8s\n",
        b"r\xe9serv\xe9\n",
    )


def test_ssh_loopback(th_env, loopback_holder, calls, invoke):
    _, home = th_env
    remote = loopback_holder("vm")
    command = (
        'read -r line; printf "%s\\n" "$HOME" "$line"; '
        'printf "%s\\n" "$TUNNELHOLDER_TEST" >&2; exit 7'
    )
    result = invoke("ssh", "-T", "alice@vm", command, input="request body\n")
    assert (result.returncode, result.stdout, result.stderr) == (
        7,
        f"{remote}\nrequest body\n",
        "1\n",
    )
    result = invoke("ssh", "vm", 'exec "$HOME/.local/bin/tunnelholder" agent hello')
    assert result.returncode == 0
    assert json.loads(result.stdout)["interface"] == 3
    result = invoke("ssh", "vm", "ip -4 route get 192.0.2.1")
    assert result.returncode == 2
    assert calls()[0] == {
        "program": "ssh",
        "args": ["-T", "alice@vm", command],
        "home": str(home),
    }
    assert calls()[-1] == {
        "program": "ip",
        "args": ["-4", "route", "get", "192.0.2.1"],
        "home": str(remote),
    }


def test_ssh_hashes_large_binary_input(th_env, state, calls):
    env, home = th_env
    state.update(lambda data: data["hosts"].update(vm={"copy": {"read_stdin": True}}))
    payload = bytes(range(256)) * 256
    result = subprocess.run(
        [home / "bin/ssh", "vm", "copy"],
        input=payload,
        env=env,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0
    assert calls() == [
        {
            "program": "ssh",
            "args": ["vm", "copy"],
            "home": str(home),
            "stdin_sha256": hashlib.sha256(payload).hexdigest(),
        }
    ]


def test_ssh_shared_connection(state, invoke):
    state.update(lambda data: data["hosts"].update(vm={}))
    assert invoke("ssh", "-O", "check", "vm").returncode == 255
    assert invoke("ssh", "-M", "-N", "-f", "vm").returncode == 0
    pid = state.load()["masters"]["vm"]
    result = invoke("ssh", "-O", "check", "vm")
    assert result.returncode == 0
    assert f"pid={pid}" in result.stderr
    assert invoke("ssh", "-O", "exit", "vm").returncode == 0
    assert invoke("ssh", "-O", "check", "vm").returncode == 255
    assert state.load()["masters"] == {}


def test_ssh_evaluates_config_with_real_program(th_env, state, calls, invoke):
    _, home = th_env
    included = home / ".ssh/config.d/fixture.conf"
    included.parent.mkdir(parents=True)
    included.write_text("Host vm\n    HostName isolated.invalid\n", encoding="utf-8")
    config = home / ".ssh/config"
    config.write_text("Include ~/.ssh/config.d/fixture.conf\n", encoding="utf-8")
    args = ["-G", "-F", str(config), "vm"]

    expected = invoke(state.load()["real_ssh"], *args)
    actual = invoke("ssh", *args)
    assert actual.returncode == expected.returncode == 0, expected.stderr
    assert actual.stdout == expected.stdout
    assert "hostname isolated.invalid" in actual.stdout.splitlines()
    assert calls() == [{"program": "ssh", "args": args, "home": str(home)}]


def test_tunnel_process_lifecycle(th_env, state, calls, invoke):
    _, home = th_env
    args = [
        "--interface",
        "vpn0",
        "--passwd-on-stdin",
        "vpn.example.edu",
    ]
    assert invoke("sudo", "-v").returncode == 0
    assert (
        invoke("sudo", "-n", "openconnect", *args, input="fake-cookie\n").returncode
        == 0
    )
    (pid,) = state.load()["processes"]
    directory = home / "proc" / pid
    assert (directory / "stat").read_text().split()[21] == str(int(pid))
    assert (directory / "cmdline").read_bytes().split(b"\0") == [
        *(arg.encode() for arg in ["openconnect", *args]),
        b"",
    ]
    assert (directory / "comm").read_text() == "openconnect\n"
    assert (directory / "exe").readlink() == home / "bin/openconnect"
    assert "vpn0: <UP>" in invoke("ip", "link", "show", "vpn0").stdout
    assert invoke("pgrep", "-x", "openconnect").stdout == f"{pid}\n"
    assert invoke("sudo", "-n", "kill", "-0", pid).returncode == 0
    assert invoke("sudo", "-n", "kill", "-TERM", pid).returncode == 0
    assert not directory.exists()
    assert state.load()["processes"] == {}
    assert invoke("pgrep", "-f", "vpn.example.edu").returncode == 1
    assert calls()[:3] == [
        {"program": "sudo", "args": ["-v"], "home": str(home)},
        {"program": "sudo", "args": ["-n", "openconnect", *args], "home": str(home)},
        {
            "program": "openconnect",
            "args": args,
            "home": str(home),
            "stdin": "fake-cookie\n",
        },
    ]


def test_second_home_shares_state_and_log(th_env, state, calls, invoke):
    env, home = th_env
    holder = home / "hosts/vm/home"
    holder.mkdir(parents=True)
    (holder / ".tunnelholder-test-home").touch()
    install(holder, root=home)
    holder_env = {
        "HOME": str(holder),
        "PATH": env["PATH"].replace(str(home / "bin"), str(holder / "bin"), 1),
    }
    args = ["-n", "openconnect", "-i", "vpn0", "vpn.example.edu"]

    assert invoke("sudo", "-v").returncode == 0
    assert invoke("sudo", *args, **holder_env).returncode == 0
    (pid,) = state.load()["processes"]
    assert (holder / "proc" / pid / "exe").readlink() == holder / "bin/openconnect"
    assert not (home / "proc" / pid).exists()
    assert invoke("pgrep", "-x", "openconnect").stdout == f"{pid}\n"
    assert invoke("sudo", "-n", "kill", "-INT", pid, **holder_env).returncode == 0
    assert not (holder / "proc" / pid).exists()
    assert not (holder / "calls.jsonl").exists()
    assert not (holder / "state.json").exists()
    assert calls() == [
        {"program": "sudo", "args": ["-v"], "home": str(home)},
        {"program": "sudo", "args": args, "home": str(holder)},
        {"program": "openconnect", "args": args[2:], "home": str(holder)},
        {"program": "pgrep", "args": ["-x", "openconnect"], "home": str(home)},
        {"program": "sudo", "args": ["-n", "kill", "-INT", pid], "home": str(holder)},
    ]


@pytest.mark.parametrize("slicer", ["works", "fails"])
def test_openconnect_background_setup(state, invoke, slicer):
    args = ["-i", "vpn0", "--script", "vpn-slice 192.0.2.1", "--background", "vpn"]
    replies = {"vpn-slice": {"code": 1}} if slicer == "fails" else {}
    state.update(lambda data: data["replies"].update(replies))
    assert invoke("sudo", "-n", "openconnect", *args).returncode == 0
    assert state.load()["interfaces"] == {}
    # The setup is due after the second `ip` call has been answered.
    replace = ["ip", "route", "replace", "192.0.2.1/32", "dev", "vpn0"]
    result = invoke(*replace)
    assert (result.returncode, result.stderr) == (1, 'Cannot find device "vpn0"\n')
    assert invoke("ip", "link", "show", "vpn0").returncode == 2
    if slicer == "works":
        assert "vpn0: <UP>" in invoke("ip", "link", "show", "vpn0").stdout
        route = invoke("ip", "route", "get", "192.0.2.1").stdout
        assert route == "192.0.2.1 dev vpn0\n"
    else:
        result = invoke(*replace)
        assert (result.returncode, result.stderr) == (
            2,
            "Error: Device for nexthop is not up.\n",
        )
        assert state.load()["interfaces"] == {"vpn0": "DOWN"}
    (pid,) = state.load()["processes"]
    assert invoke("sudo", "-n", "kill", "-INT", pid).returncode == 0
    assert state.load()["interfaces"] == {} and state.load()["routes"] == {}


def test_openconnect_failure(state, invoke):
    reply = {"stderr": "login failed\n", "code": 1}
    state.update(lambda data: data["replies"].update(openconnect=reply))
    result = invoke("openconnect", "-i", "vpn0")
    assert (result.returncode, result.stderr) == (1, "login failed\n")
    assert state.load()["processes"] == {}
    assert state.load()["interfaces"] == {}


def test_openvpn_standin_management_and_hook(th_env, state, calls, invoke):
    _, home = th_env
    device, address = "th-standin", "192.0.2.94"
    hook, log = home / "up", home / "log"
    pid_file, path = home / "pid", home / "management"
    hook.write_text(openvpn.hook_text(home / "bin/ip", device, [address]))
    state.update(
        lambda data: data["replies"].update(
            {
                "openvpn": {
                    "password": ["fixture-one", "fixture-two", "fixture-three"],
                    "management_lines": [">PASSWORD:Auth-Token:synthetic-fixture"],
                }
            }
        )
    )
    version = invoke("openvpn", "--version")
    assert version.returncode == 0
    assert version.stdout.startswith("OpenVPN 2.6.14 ")
    result = invoke(
        "openvpn",
        "--config",
        "stdin",
        "--dev",
        device,
        "--up",
        f'/bin/sh "{hook}"',
        "--writepid",
        str(pid_file),
        "--log-append",
        str(log),
        "--management",
        str(path),
        "unix",
        "--management-query-passwords",
        input="client\nremote 203.0.113.41 1194 udp\n",
    )
    assert result.returncode == 0, result.stderr
    pid = pid_file.read_text().strip()

    def connect():
        return ovpn_mgmt.connect(path, time.monotonic() + 5, lambda: True)

    def next_question(conn):
        for line in ovpn_mgmt.lines(conn, deadline=time.monotonic() + 5):
            if ovpn_mgmt.question(line):
                return
        pytest.fail("OpenVPN stand-in closed before a question.")

    try:
        with connect() as conn:
            lines = ovpn_mgmt.lines(conn, deadline=time.monotonic() + 5)
            assert next(lines).startswith(">INFO:")
            assert ovpn_mgmt.token(next(lines))
            assert ovpn_mgmt.question(next(lines))
            assert not state.load()["interfaces"]
        with connect() as conn:
            next_question(conn)
            ovpn_mgmt.answer(conn, "user", "fixture-one", time.monotonic() + 5)
        assert state.load()["addresses"] == {device: "10.8.0.2/32"}
        assert state.load()["interfaces"] == {device: "UP"}
        assert state.load()["routes"] == {address: f"dev {device}"}
        with connect() as conn:
            (home / "ask-again").touch()
            next_question(conn)
            ovpn_mgmt.answer(conn, "user", "fixture-two", time.monotonic() + 5)
        with connect() as conn:
            (home / "reject-token").touch()
            lines = ovpn_mgmt.lines(conn, deadline=time.monotonic() + 5)
            assert any(ovpn_mgmt.refused(line) for line in lines)
            next_question(conn)
            ovpn_mgmt.answer(conn, "user", "fixture-three", time.monotonic() + 5)
    finally:
        assert invoke("kill", "-INT", pid).returncode == 0
        state.finish_openvpn_workers()

    assert not path.exists()
    assert not pid_file.exists()
    assert not state.load()["processes"]
    assert not state.load()["addresses"]
    assert not state.load()["routes"]
    assert [
        call["stdin"]
        for call in calls()
        if call["program"] == "openvpn-management" and call["args"][0] == "password"
    ] == [
        'password "Auth" "fixture-one"',
        'password "Auth" "fixture-two"',
        'password "Auth" "fixture-three"',
    ]


def test_routes(th_env, state, calls, invoke):
    _, home = th_env
    assert invoke("ip", "route", "show", "default").stdout == ""
    assert invoke("ip", "route", "replace", "default", "dev", "eth0").returncode == 0
    assert invoke("ip", "route", "show", "default").stdout == "default dev eth0\n"
    assert invoke("ip", "route", "get", "192.0.2.1").stdout == "192.0.2.1 dev eth0\n"
    assert invoke("vpn-slice", "192.0.2.1", "192.0.2.2", TUNDEV="vpn0").returncode == 0
    assert (
        invoke("ip", "-4", "route", "get", "192.0.2.1").stdout == "192.0.2.1 dev vpn0\n"
    )
    assert invoke("ip", "route", "replace", "192.0.2.1", "dev", "vpn1").returncode == 0
    assert state.load()["routes"] == {
        "default": "dev eth0",
        "192.0.2.1": "dev vpn1",
        "192.0.2.2": "dev vpn0",
    }
    assert calls()[4] == {
        "program": "vpn-slice",
        "args": ["192.0.2.1", "192.0.2.2"],
        "home": str(home),
    }


@pytest.mark.parametrize("program", ["openconnect-sso", "gp-saml-gui"])
def test_login_helpers(th_env, state, calls, invoke, program):
    _, home = th_env
    reply = {
        "stdout": "COOKIE=dummy\nunrecognized=$(bad)\n",
        "stderr": "note\n",
        "code": 3,
    }
    state.update(lambda data: data["replies"].update({program: reply}))
    result = invoke(program, "vpn.example.edu")
    assert (result.stdout, result.stderr, result.returncode) == (
        reply["stdout"],
        reply["stderr"],
        reply["code"],
    )
    assert calls() == [
        {"program": program, "args": ["vpn.example.edu"], "home": str(home)}
    ]


def test_login_helper_output_from_environment(state, calls, invoke):
    _reply = {"stdout": "state output", "stderr": "state diagnostic", "code": 1}
    state.update(lambda data: data["replies"].update({"openconnect-sso": _reply}))
    result = invoke(
        "openconnect-sso",
        TUNNELHOLDER_TEST_HELPER_OUTPUT="ephemeral output",
        TUNNELHOLDER_TEST_HELPER_ERROR="ephemeral diagnostic",
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        1,
        "ephemeral output",
        "ephemeral diagnostic",
    )
    assert state.load()["replies"]["openconnect-sso"] == _reply
    assert calls()[0].keys() == {"program", "args", "home"}


def test_limactl(th_env, state, calls, invoke):
    _, home = th_env
    state.update(
        lambda data: data["instances"].update(
            vm={"status": "Stopped", "sshLocalPort": 2200}
        )
    )
    assert json.loads(invoke("limactl", "list", "--json").stdout) == {
        "name": "vm",
        "status": "Stopped",
        "sshLocalPort": 2200,
    }
    assert (
        invoke("limactl", "--log-level=warn", "start", "--tty=false", "vm").returncode
        == 0
    )
    assert (
        json.loads(invoke("limactl", "list", "--json", "vm").stdout)["status"]
        == "Running"
    )
    assert invoke("limactl", "stop", "vm").returncode == 0
    assert state.load()["instances"]["vm"]["status"] == "Stopped"
    assert invoke("limactl", "delete", "vm").returncode == 0
    assert invoke("limactl", "list", "--json").stdout == ""
    assert calls()[-1] == {
        "program": "limactl",
        "args": ["list", "--json"],
        "home": str(home),
    }


def test_services(th_env, state, calls, invoke):
    _, home = th_env
    # A service is known by its script, as OpenRC knows it.
    (home / "etc/init.d").mkdir(parents=True)
    (home / "etc/init.d/tailscale").touch()
    assert invoke("rc-service", "tailscale", "status").returncode == 3
    assert invoke("rc-service", "tailscale", "start").returncode == 0
    assert invoke("rc-service", "tailscale", "status").returncode == 0
    assert json.loads(invoke("tailscale", "status", "--json").stdout) == {
        "BackendState": "Stopped"
    }
    assert invoke("tailscale", "up").returncode == 0
    assert json.loads(invoke("tailscale", "status", "--json").stdout) == {
        "BackendState": "Running"
    }
    assert invoke("tailscale", "down").returncode == 0
    assert invoke("rc-service", "tailscale", "stop").returncode == 0
    assert state.load()["services"] == {"tailscale": "stopped"}
    assert state.load()["backend_state"] == "Stopped"
    assert calls()[-2:] == [
        {"program": "tailscale", "args": ["down"], "home": str(home)},
        {"program": "rc-service", "args": ["tailscale", "stop"], "home": str(home)},
    ]


def test_provision_programs(th_env, state, calls, invoke):
    _, home = th_env
    source = home / "rules.nft"
    source.write_text("table inet example {}\n", encoding="utf-8")
    destination = home / "etc/nftables.d/tunnelholder.nft"
    destination.parent.mkdir(parents=True)
    install_args = ["-m", "644", str(source), "/etc/nftables.d/tunnelholder.nft"]
    assert invoke("sudo", "-n", "apk", "add", "openconnect").returncode == 0
    assert invoke("sudo", "-n", "nft", "-c", "-f", str(source)).returncode == 0
    assert invoke("sudo", "-n", "install", *install_args).returncode == 0
    assert destination.read_bytes() == source.read_bytes()
    assert destination.stat().st_mode & 0o777 == 0o644
    service = ["add", "tunnelholder-firewall", "boot"]
    assert invoke("sudo", "-n", "rc-update", *service).returncode == 0
    assert state.load()["runlevels"] == {"boot": ["tunnelholder-firewall"]}
    state.update(
        lambda data: data["replies"].update(
            {"python3 --version": {"stdout": "Python 3.10.12\n"}}
        )
    )
    assert invoke("python3", "--version").stdout == "Python 3.10.12\n"
    assert [(call["program"], call["args"]) for call in calls()[1::2]] == [
        ("apk", ["add", "openconnect"]),
        ("nft", ["-c", "-f", str(source)]),
        ("install", install_args),
        ("rc-update", service),
    ]


def test_lima_named_template_and_formatted_state(th_env, state, invoke):
    _, home = th_env
    template = home / "vm.yaml"
    template.touch()
    assert invoke("limactl", "--version").stdout == "limactl version 2.1.2\n"
    assert (
        invoke(
            "limactl",
            "--log-level=warn",
            "start",
            "--name=th-vm",
            "--tty=false",
            "--timeout=2s",
            str(template),
        ).returncode
        == 0
    )
    fmt = ("list", "--format", "{{.Status}}", "th-vm")
    assert invoke("limactl", *fmt).stdout == "Running\n"
    key = invoke(
        "limactl", "shell", "th-vm", "cat", "/etc/ssh/ssh_host_ed25519_key.pub"
    )
    assert key.returncode == 0
    assert key.stdout.startswith("ssh-ed25519 ")
    state.update(lambda data: data["instances"]["th-vm"].update(status="Broken"))
    assert invoke("limactl", *fmt).stdout == "Broken\n"
    state.update(
        lambda data: data["replies"].update(
            {"limactl list": {"code": 4, "stderr": "list failed\n"}}
        )
    )
    result = invoke("limactl", *fmt)
    assert result.returncode == 4
    assert result.stderr == "list failed\n"


def test_lima_stop_can_wait_on_a_gate(th_env, state, invoke):
    _, home = th_env
    state.update(
        lambda data: (
            data["instances"].update({"th-vm": {"status": "Running"}}),
            data["replies"].update({"limactl stop": {"wait_for": "allow-stop"}}),
        )
    )
    with pytest.raises(subprocess.TimeoutExpired):
        subprocess.run(
            ["limactl", "stop", "--tty=false", "th-vm"],
            env=th_env[0],
            capture_output=True,
            timeout=0.5,
            check=False,
        )
    assert state.load()["instances"]["th-vm"]["status"] == "Running"
    (home / "allow-stop").touch()
    assert invoke("limactl", "stop", "--tty=false", "th-vm").returncode == 0
    assert state.load()["instances"]["th-vm"]["status"] == "Stopped"


def test_tailscale_scripted_backend_states(state, invoke):
    state.update(lambda data: data.update(backend_states=["Starting", "Running"]))
    for expected in ("Starting", "Running", "Running"):
        result = invoke("tailscale", "status", "--json")
        assert result.returncode == 0
        assert json.loads(result.stdout) == {"BackendState": expected}


def test_tailscale_status_enrollment_and_version(state, invoke):
    fixture = {
        "BackendState": "NeedsLogin",
        "Peer": {"nodekey:office": {"Active": True}},
    }
    state.update(
        lambda data: data.update(
            tailscale_status=fixture,
            replies={"tailscale up": {"stderr": "https://login.example.org/enroll\n"}},
        )
    )
    assert json.loads(invoke("tailscale", "status", "--json").stdout) == fixture
    up = invoke("tailscale", "up", "--hostname=alice-vm", "--accept-dns=false")
    assert up.returncode == 0
    assert "https://login.example.org/enroll" in up.stderr
    payload = json.loads(invoke("tailscale", "status", "--json").stdout)
    assert payload == {
        **fixture,
        "BackendState": "Running",
        "Self": {"HostName": "alice-vm"},
    }
    assert invoke("tailscale", "version").stdout == "1.2.3\n"


def test_unknown_service_does_not_exist(state, invoke):
    for operation in ("status", "start"):
        result = invoke("rc-service", "tailscale", operation)
        assert result.returncode == 1
        assert result.stderr == " * rc-service: service `tailscale' does not exist\n"
    assert state.load()["services"] == {}


def test_sudo_file_tools_write_in_holder_home(th_env, invoke):
    _, home = th_env
    for tool in ("mkdir", "mktemp", "tee", "chmod", "mv"):
        (home / "bin" / tool).symlink_to(shutil.which(tool))
    assert invoke("sudo", "-n", "mkdir", "-p", "/etc/init.d").returncode == 0
    staged = invoke("sudo", "-n", "mktemp", "/etc/init.d/tailscale.XXXXXXXX")
    assert staged.returncode == 0
    path = staged.stdout.strip()
    assert Path(path).parent == (home / "etc/init.d").resolve()
    assert (
        invoke("sudo", "-n", "tee", path, input="#!/sbin/openrc-run\n").returncode == 0
    )
    assert invoke("sudo", "-n", "chmod", "755", path).returncode == 0
    moved = invoke("sudo", "-n", "mv", "-f", path, "/etc/init.d/tailscale")
    assert moved.returncode == 0
    service = home / "etc/init.d/tailscale"
    assert service.read_text(encoding="utf-8") == "#!/sbin/openrc-run\n"
    assert service.stat().st_mode & 0o777 == 0o755
    assert sorted(entry.name for entry in service.parent.iterdir()) == ["tailscale"]


def test_service_start_fails_once(state, invoke):
    state.update(
        lambda data: (
            data["services"].update(tailscale="stopped"),
            data["replies"].update({"rc-service tailscale start": [{"code": 1}]}),
        )
    )
    assert invoke("rc-service", "tailscale", "start").returncode == 1
    assert invoke("rc-service", "tailscale", "status").returncode == 3
    assert invoke("rc-service", "tailscale", "start").returncode == 0
    assert invoke("rc-service", "tailscale", "status").returncode == 0


def test_scripted_status_replies_come_first(state, invoke):
    state.update(
        lambda data: data.update(
            services={"tailscale": "started"},
            replies={
                "rc-service tailscale status": [
                    {"code": 8, "stdout": " * status: starting\n"}
                ],
                "tailscale status --json": [
                    {"code": 1, "stderr": "failed to connect to local tailscaled\n"}
                ],
            },
        )
    )
    starting = invoke("rc-service", "tailscale", "status")
    assert (starting.returncode, starting.stdout) == (8, " * status: starting\n")
    started = invoke("rc-service", "tailscale", "status")
    assert (started.returncode, started.stdout) == (0, " * status: started\n")
    absent = invoke("tailscale", "status", "--json")
    assert (absent.returncode, absent.stdout) == (1, "")
    assert "failed to connect" in absent.stderr
    assert json.loads(invoke("tailscale", "status", "--json").stdout) == {
        "BackendState": "Stopped"
    }


def test_curl_serves_only_test_fixtures(th_env, invoke):
    _, home = th_env
    fixtures = home / "curl"
    fixtures.mkdir()
    base = "https://pkgs.tailscale.com/stable/"
    archive = "tailscale_1.2.3_amd64.tgz"
    data = b"test archive\0"
    digest = hashlib.sha256(data).hexdigest().encode()
    destination = home / "tmp/response"
    for request, name, payload in (
        ("?mode=json", "stable.json", b"{}"),
        (archive, archive, data),
        (f"{archive}.sha256", f"{archive}.sha256", digest),
    ):
        (fixtures / name).write_bytes(payload)
        result = invoke(
            "curl", "--proto", "=https", base + request, "-o", str(destination)
        )
        assert result.returncode == 0, result.stderr
        assert destination.read_bytes() == payload
    assert (
        invoke("curl", "https://example.org/", "-o", str(destination)).returncode == 2
    )
    assert (
        invoke("curl", base + "../stable.json", "-o", str(destination)).returncode == 22
    )


@pytest.fixture
def askpass_recorder(th_env):
    _, home = th_env
    executable = home / "record-askpass"
    marker = executable.with_suffix(".ran")
    executable.write_text('#!/bin/sh\ntouch "$0.ran"\nexit 1\n', encoding="utf-8")
    executable.chmod(0o700)
    return str(executable), marker


def test_sudo_password_required_askpass_and_noninteractive(
    th_env, state, calls, askpass_recorder
):
    env, _ = th_env
    executable, marker = askpass_recorder
    env = {**env, "SUDO_ASKPASS": executable, "WAYLAND_SOCKET": "7"}
    state.update(
        lambda data: data["replies"].update({"sudo -v": {"password_required": True}})
    )
    for args in (["-n", "-v"], ["-v"]):
        result = subprocess.run(
            ["sudo", *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            start_new_session=True,
            timeout=8,
        )
        assert result.returncode == 1
        if args[0] == "-n":
            assert result.stderr == "sudo: a password is required\n"
            assert not marker.exists()
        else:
            assert marker.exists()
            assert result.stderr == ""
    events = [call["event"] for call in calls() if "event" in call]
    assert events == ["password-required", "password-required", "askpass"]


def test_ssh_password_required_for_jump(th_env, state, calls, invoke, askpass_recorder):
    _, home = th_env
    executable, marker = askpass_recorder
    config = home / "ssh-config"
    config.write_text(
        "Host vm\n    HostName target.example.org\n    ProxyJump goal\n",
        encoding="utf-8",
    )
    state.update(
        lambda data: data["replies"].update(
            {"ssh password goal": {"password_required": True}}
        )
    )
    options = ("-F", str(config), "-o", "BatchMode=yes")
    password_env = {"SSH_ASKPASS": executable, "SSH_ASKPASS_REQUIRE": "force"}
    assert invoke("ssh", *options, "goal", **password_env).returncode == 255
    assert not marker.exists()
    result = invoke("ssh", *options, "vm", "true", **password_env)
    assert result.returncode == 255
    assert "Permission denied (publickey,password)." in result.stderr
    assert marker.exists()
    [prompt] = [call for call in calls() if call.get("event") == "askpass"]
    assert prompt["args"] == ["-F", str(config), "-W", "target.example.org:22", "goal"]


def test_ssh_separate_session_relays_and_reaps(loopback_holder, state, calls, invoke):
    loopback_holder("vm")
    state.update(lambda data: data["replies"].update({"ssh separate-session vm": {}}))
    command = 'read -r line; printf "%s\\n" "$line"; printf "%s\\n" "note" >&2; exit 7'
    result = invoke("ssh", "-T", "vm", command, input="payload\n")
    assert (result.returncode, result.stdout, result.stderr) == (
        7,
        "payload\n",
        "note\n",
    )
    started, exited = calls()
    assert started["agent_pid"] != started["ssh_pid"]
    assert exited["agent_pid"] == started["agent_pid"]
    assert (exited["event"], exited["status"]) == ("agent-exit", 7)
