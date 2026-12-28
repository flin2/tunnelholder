import errno
import json
import os
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

import pytest
from standins import driver, vpn

from tunnelholder import paths
from tunnelholder.cli import COMMANDS, build_parser, main
from tunnelholder.errors import ActionFailed, ConfigError
from tunnelholder.tunnel import netns


def _command(
    ready, *, name="campus", addresses=("192.0.2.1", "192.0.2.2"), device="th-campus"
):
    return (
        "agent",
        "namespace",
        name,
        *addresses,
        "--device",
        device,
        "--ready",
        str(ready),
    )


def test_helper_parses_addresses_and_refuses_test_switch(run_th, th_env):
    env, _ = th_env
    ready = netns.ready_path("campus", env)
    result = run_th(*_command(ready))
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "The namespace helper does not run under the test switch.\n"
    assert not ready.exists()


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "CAMPUS"},
        {"device": "."},
        {"addresses": ("192.0.2.1", "192.0.2.999")},
        {"addresses": ()},
        {"ready": "relative.helper"},
    ],
)
def test_invalid_helper_arguments(run_th, th_env, changes):
    env, _ = th_env
    ready = netns.ready_path("campus", env)
    arguments = {"ready": ready, **changes}
    result = run_th(*_command(**arguments))
    assert result.returncode == 2
    assert not ready.exists()

    args = build_parser(COMMANDS).parse_args(_command(**arguments))
    with pytest.raises(ConfigError) as failure:
        netns._helper_arguments(args)
    assert failure.value.problems[0].code == "invalid-agent-input"


@pytest.mark.parametrize(
    "variable,value",
    [
        ("VPNFD", None),
        ("VPNFD", "999999"),
        ("VPNFD", "stream"),
        ("VPNFD", "not-numeric"),
        ("VPNPID", None),
        ("VPNPID", "-1"),
        ("VPNPID", "2147483647"),
        ("INTERNAL_IP4_ADDRESS", None),
        ("INTERNAL_IP4_ADDRESS", "2001:db8::1"),
        ("INTERNAL_IP4_MTU", None),
        ("INTERNAL_IP4_MTU", "67"),
        ("INTERNAL_IP4_MTU", "65536"),
    ],
)
def test_invalid_helper_environment(th_env, monkeypatch, capsys, variable, value):
    env, _ = th_env
    ready = netns.ready_path("campus", env)
    # Keep the fake proc tree and fail the test if bad input reaches namespace setup.
    monkeypatch.setattr(netns, "_standin", lambda env: False)
    monkeypatch.setattr(netns, "_unshare", lambda: pytest.fail("unexpected unshare"))
    monkeypatch.setattr(netns.sys, "platform", "linux")
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream,
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as datagram,
    ):
        # The helper owns the inherited descriptor, so pass it a duplicate.
        with_fd = stream if value == "stream" else datagram
        fd = os.dup(with_fd.fileno())
        settings = {
            **env,
            "VPNFD": str(fd),
            "VPNPID": "1",
            "INTERNAL_IP4_ADDRESS": "192.0.2.10",
            "INTERNAL_IP4_MTU": "1400",
        }
        if value is None:
            settings.pop(variable)
        elif value != "stream":
            settings[variable] = value
        for key, setting in settings.items():
            monkeypatch.setenv(key, setting)
        if value is None:
            monkeypatch.delenv(variable, raising=False)

        try:
            assert main(_command(ready)) == 1
        finally:
            try:
                os.close(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise

    result = capsys.readouterr()
    assert result.out == ""
    assert len(result.err.splitlines()) == 1
    assert variable in result.err
    assert not ready.exists()


def test_capability_checks_platform_before_system_calls(monkeypatch):
    def unexpected(*_):
        pytest.fail("capability attempted a namespace syscall")

    monkeypatch.setattr(netns.sys, "platform", "darwin")
    monkeypatch.setattr(netns, "_child_result", unexpected)
    assert netns.capability({}) == {
        "available": False,
        "reason": "unsupported-platform",
        "detail": "namespace mode needs Linux",
    }


@pytest.mark.parametrize(
    "fault",
    ["symlink", "permissions", "extra", "start-time", "duplicate", "bool-pid", "fifo"],
)
def test_read_ready_refuses_invalid_file(th_env, fault):
    env, _ = th_env
    path = netns.ready_path("campus", env)
    assert netns.read_ready(path, env) is None
    path.parent.mkdir(parents=True)
    data = {"pid": 1, "pid_start": "101"}
    if fault == "symlink":
        target = path.parent / "target"
        target.write_text(json.dumps(data))
        target.chmod(0o600)
        path.symlink_to(target)
    elif fault == "fifo":
        os.mkfifo(path, 0o600)
    else:
        if fault == "extra":
            data["extra"] = True
        if fault == "start-time":
            data["pid_start"] = "101a"
        if fault == "bool-pid":
            data["pid"] = True
        text = (
            '{"pid": 2, "pid": 1, "pid_start": "101"}'
            if fault == "duplicate"
            else json.dumps(data)
        )
        path.write_text(text)
        path.chmod(0o644 if fault == "permissions" else 0o600)
    with pytest.raises(ActionFailed) as error:
        netns.read_ready(path, env)
    assert error.value.problems[0].code == "start-failed"


def _invoke(env, *args):
    return subprocess.run(
        args, env=env, capture_output=True, text=True, check=False, timeout=5
    )


def _fake_vpn(env, home):
    ready = netns.ready_path("campus", env)
    ready.parent.mkdir(parents=True, exist_ok=True)
    pidfile = home / "campus pid"
    words = ["python3", "/a holder/th.pyz", *_command(ready)]
    script = (
        shlex.join(["exec", *words]) + f" >>{shlex.quote(str(home / 'vpn log'))} 2>&1"
    )
    result = _invoke(
        env,
        "openconnect",
        "--script-tun",
        "--script",
        script,
        "--background",
        "--pid-file",
        str(pidfile),
        "vpn.example",
    )
    assert result.returncode == 0, result.stderr
    return ready, pidfile, words


@pytest.mark.parametrize("stop_target", ["helper", "openconnect"])
def test_namespace_standins(th_env, state, calls, monkeypatch, stop_target):
    env, home = th_env

    def unexpected(*_):
        pytest.fail("unexpected namespace syscall or process signal")

    for name in ("unshare", "setns", "pidfd_open", "kill"):
        monkeypatch.setattr(os, name, unexpected, raising=False)
    monkeypatch.setattr(netns, "_libc_call", unexpected)

    assert netns.capability(env) == {"available": True, "reason": None, "detail": None}
    denied = {"available": False, "reason": "tun-denied", "detail": "not allowed"}
    state.update(lambda data: data["replies"].update({"netns capability": denied}))
    assert netns.capability(env) == denied

    ready, pidfile, words = _fake_vpn(env, home)
    vpn_pid = int(pidfile.read_text())
    helper = netns.read_ready(ready, env)
    assert helper is not None
    pid, start = helper["pid"], helper["pid_start"]
    assert pid != vpn_pid
    assert netns.process_start(pid, env) == start
    assert netns.process_start(vpn_pid, env) is not None
    assert state.load()["processes"][str(pid)]["args"] == words
    assert state.load()["interfaces"] == {}
    assert (home / "proc" / str(pid) / "cmdline").read_bytes().split(b"\0") == [
        *(os.fsencode(word) for word in words),
        b"",
    ]
    assert any(
        call["program"] == "agent namespace" and call["args"] == words
        for call in calls()
    )

    watch = netns.Watch(pid, start, env)
    assert watch.fileno() is None and watch.alive()
    netns.join(pid, start, env)
    with pytest.raises(ActionFailed) as error:
        netns.join(pid, start + "0", env)
    assert error.value.problems[0].code == "namespace-join"
    assert netns.inspect(pid, start + "0", "th-campus", [], [], env) is None
    assert netns.inspect(
        pid,
        start,
        "th-campus",
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        [["192.0.2.2", 22]],
        env,
    ) == {
        "device": True,
        "routes": {
            "192.0.2.1": {"dev": "th-campus", "host": True},
            "192.0.2.2": {"dev": "th-campus", "host": True},
            "192.0.2.3": {"dev": None, "host": False},
        },
        "default": [],
        "probes": [{"address": "192.0.2.2", "port": 22, "ok": False}],
    }

    target = pid if stop_target == "helper" else vpn_pid
    assert _invoke(env, "kill", "-INT", str(target)).returncode == 0
    assert not watch.alive()
    assert netns.process_start(vpn_pid, env) is None
    assert state.load()["namespaces"] == {}
    assert not pidfile.exists()
    assert netns.read_ready(ready, env) == helper
    assert not any(call["program"] == "sudo" for call in calls())


@pytest.mark.parametrize("scripted_helper", ["none", "changed"])
def test_namespace_standin_scripted_helper(th_env, state, scripted_helper):
    env, home = th_env
    routes = {"192.0.2.1": {"dev": "other", "host": False}}
    reply = (
        {"helper": "none"}
        if scripted_helper == "none"
        else {
            "routes": routes,
            "default": ["th-campus"],
        }
    )
    state.update(lambda data: data["replies"].update(openconnect=reply))
    ready, pidfile, _ = _fake_vpn(env, home)
    assert pidfile.is_file()
    helper = netns.read_ready(ready, env)
    if scripted_helper == "none":
        assert helper is None
        assert state.load()["namespaces"] == {}
    else:
        assert helper is not None
        result = netns.inspect(
            helper["pid"], helper["pid_start"], "th-campus", list(routes), [], env
        )
        assert result["routes"] == routes
        assert result["default"] == ["th-campus"]


def test_namespace_standin_only_attempts_loopback_connections(monkeypatch):
    def connect(target, *, timeout):
        assert target == ("127.0.0.1", 22)
        assert timeout > 0
        return nullcontext()

    monkeypatch.setattr(driver.socket, "create_connection", connect)
    assert driver._netns_probe("127.0.0.1", 22)
    assert not driver._netns_probe("192.0.2.1", 22)


def test_namespace_switch_passes_to_loopback(th_env, loopback_holder):
    env, _ = th_env
    loopback_holder()
    env = {**env, "TUNNELHOLDER_TEST_NETNS": "fixture-value"}
    command = "printf '%s' \"$TUNNELHOLDER_TEST_NETNS\""
    result = _invoke(env, "ssh", "office", command)
    assert result.returncode == 0 and result.stdout == "fixture-value"


def _route_hex(address):
    return f"{struct.unpack('=I', socket.inet_aton(address))[0]:08X}"


def test_route_table_selects_longest_up_route():
    rows = [
        ("eth0", "0.0.0.0", "0.0.0.0", "0003"),
        ("tun0", "192.0.2.1", "255.255.255.255", "0005"),
        ("tun1", "192.0.2.0", "255.255.255.0", "0001"),
        ("tun2", "192.0.2.2", "255.255.255.255", "0004"),
        ("eth1", "0.0.0.0", "0.0.0.0", "0000"),
    ]
    text = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
    text += "\n".join(
        f"{dev}\t{_route_hex(dst)}\t00000000\t{flags}\t0\t0\t0\t"
        f"{_route_hex(mask)}\t0\t0\t0"
        for dev, dst, mask, flags in rows
    )
    routes, defaults = netns._route_table(
        text, ["192.0.2.1", "192.0.2.2", "198.51.100.1"]
    )
    assert routes == {
        "192.0.2.1": {"dev": "tun0", "host": True},
        "192.0.2.2": {"dev": "tun1", "host": False},
        "198.51.100.1": {"dev": "eth0", "host": False},
    }
    assert defaults == ["eth0"]
    assert netns._route_table(text.splitlines()[0], ["192.0.2.2"]) == (
        {"192.0.2.2": {"dev": None, "host": False}},
        [],
    )


@pytest.fixture
def real_vpn(th_env):
    env, home = th_env
    with vpn.vpn(home, env) as instance:
        yield instance


def _identity(side, helpers, env):
    assert paths.proc_root(env) == Path("/proc")
    ready = netns.read_ready(netns.ready_path(side, env), env)
    assert ready is not None
    assert ready["pid"] == helpers[side].pid
    assert netns.process_start(ready["pid"], env) == ready["pid_start"]
    return ready["pid"], ready["pid_start"]


@contextmanager
def _inside_namespace(identity, env, code):
    prelude = (
        "import os, sys\nfrom tunnelholder.tunnel.netns import join\n"
        "join(int(sys.argv[1]), sys.argv[2], os.environ)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", prelude + code, str(identity[0]), identity[1]],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=5)


def _readline(child):
    assert select.select([child.stdout], [], [], 5)[0], "namespace child did not reply"
    line = child.stdout.readline()
    assert line, f"namespace child exited with status {child.poll()}"
    return line


@pytest.mark.netns
def test_helper_routes_and_probes(real_vpn):
    _, helpers, env = real_vpn
    a = _identity("a", helpers, env)
    b = _identity("b", helpers, env)
    with _inside_namespace(
        a,
        env,
        f"""
from pathlib import Path
net = Path('/proc/net')
if Path('/proc/sys/net/ipv6').is_dir():
    assert not (net / 'if_inet6').read_text().strip()
    routes = (net / 'ipv6_route').read_text().splitlines()
    assert all(row.split()[-1] != {vpn.device("a")!r} for row in routes)
print((net / 'route').read_text())
""",
    ) as child:
        text, _ = child.communicate(timeout=5)
        assert child.returncode == 0
    # Check the actual kernel entries without using the production parser.
    [row] = [line.split() for line in text.strip().splitlines()[1:]]
    device, dst, gateway, flags, _, _, _, mask, *_ = row
    assert device == vpn.device("a")
    assert dst == _route_hex(vpn.ADDRESSES["b"]) and gateway == "00000000"
    assert mask == "FFFFFFFF" and int(flags, 16) == 0x5

    with _inside_namespace(
        b,
        env,
        f"""
import socket
with socket.socket() as server:
    server.bind(({vpn.ADDRESSES["b"]!r}, 0))
    server.listen()
    print(server.getsockname()[1], flush=True)
    sys.stdin.read()
""",
    ) as child:
        port = int(_readline(child))
        result = netns.inspect(
            *a,
            device,
            [vpn.ADDRESSES["b"], "10.99.0.3"],
            [[vpn.ADDRESSES["b"], port], ["10.99.0.3", port]],
            env,
        )
    assert result == {
        "device": True,
        "routes": {
            vpn.ADDRESSES["b"]: {"dev": device, "host": True},
            "10.99.0.3": {"dev": None, "host": False},
        },
        "default": [],
        "probes": [
            {"address": vpn.ADDRESSES["b"], "port": port, "ok": True},
            {"address": "10.99.0.3", "port": port, "ok": False},
        ],
    }
    # The listener is gone, so the peer's kernel refuses the same port.
    closed = [[vpn.ADDRESSES["b"], port]]
    assert netns.inspect(*a, device, [], closed, env)["probes"] == [
        {"address": vpn.ADDRESSES["b"], "port": port, "ok": False, "refused": True}
    ]
    assert netns.inspect(a[0], a[1] + "0", device, [], [], env) is None


_DNS, _MUTE, _QUIET = "10.99.0.53", "10.99.0.54", "10.99.0.4"

# Answer DNS on an extra address of the peer, and take that address away on request.
_DNS_SERVER = f"""
import fcntl, socket, struct, threading
from tunnelholder.tunnel import netns
control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
alias = "lo:0"
for request, value in (
    (netns._SIOCSIFADDR, {_DNS!r}),
    # The default mask would make every 10.x address local to this namespace.
    (netns._SIOCSIFNETMASK, "255.255.255.255"),
):
    fcntl.ioctl(control, request, netns._ifreq(alias, netns._sockaddr_in(value)))
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(({_DNS!r}, 53))
queries = []
def serve():
    while True:
        packet, peer = server.recvfrom(4096)
        queries.append(packet)
        # REFUSED, with the question left out. Any reply proves the round trip.
        server.sendto(packet[:2] + struct.pack("!5H", 0x8005, 0, 0, 0, 0), peer)
threading.Thread(target=serve, daemon=True).start()
print("ready", flush=True)
for command in sys.stdin:
    if command.strip() == "remove":
        down = struct.pack("H", 0)
        fcntl.ioctl(control, netns._SIOCSIFFLAGS, netns._ifreq(alias, down))
    print(len(queries), b"vpn" in b"".join(queries), flush=True)
"""


@pytest.mark.netns
def test_vpn_dns_shows_whether_a_silent_tunnel_works(th_env, monkeypatch):
    env, home = th_env
    # The child that inspects a namespace is forked and keeps these limits.
    monkeypatch.setattr(netns, "_PROBE_LIMIT", 2)
    monkeypatch.setattr(netns, "_DNS_DELAY", 0.3)
    monkeypatch.setattr(netns, "_DNS_INTERVAL", 0.5)
    peer, device = vpn.ADDRESSES["b"], vpn.device("a")
    offered = f"{_DNS} {_MUTE} {_DNS} 127.0.0.1 {peer} 2001:db8::1 junk"
    with vpn.vpn(home, {**env, "INTERNAL_IP4_DNS": offered}) as (_, helpers, env):
        a = _identity("a", helpers, env)
        b = _identity("b", helpers, env)

        def routes():
            code = "print(open('/proc/net/route').read())"
            with _inside_namespace(a, env, code) as child:
                table = child.communicate(timeout=5)[0].strip()
            return {
                socket.inet_ntoa(struct.pack("=I", int(row.split()[1], 16)))
                for row in table.splitlines()[1:]
            }

        def inspect(addresses, probes, **options):
            return netns.inspect(*a, device, addresses, probes, env, **options)

        # Loopback, repeated, malformed and already routed servers get no route.
        assert routes() == {peer, _DNS, _MUTE}
        with _inside_namespace(b, env, _DNS_SERVER) as server:

            def queries(command="count"):
                server.stdin.write(f"{command}\n")
                server.stdin.flush()
                count, named = _readline(server).split()
                return int(count), named == "True"

            assert _readline(server) == "ready\n"
            # Without a name the DNS servers are left alone.
            assert "dns" not in inspect([peer], [[peer, 9]])
            assert queries() == (0, False)

            name = {"dns_name": "vpn.example.edu"}
            assert inspect([peer], [], **name, starting=True)["dns"] == "answered"
            # Only the server that answered can count as evidence later.
            assert routes() == {peer, _DNS}
            asked, named = queries()
            assert asked >= 1 and named

            # A refusal answers the question, so no DNS query is needed.
            assert "dns" not in inspect([peer], [[peer, 9]], **name)
            assert queries()[0] == asked

            code = (
                "import socket\nfrom tunnelholder.tunnel import netns\n"
                "control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                f"netns._host_route(control, {device!r}, {_QUIET!r})\n"
            )
            with _inside_namespace(a, env, code) as child:
                child.communicate(timeout=5)
                assert child.returncode == 0
            silent = [peer, _QUIET], [[_QUIET, 22]]
            result = inspect(*silent, **name)
            assert not result["probes"][0]["ok"] and result["dns"] == "answered"

            queries("remove")
            result = inspect(*silent, **name)
            assert not result["probes"][0]["ok"] and result["dns"] == "silent"
            # A silent DNS server is no fault while a destination answers.
            assert "dns" not in inspect(silent[0], [[_QUIET, 22], [peer, 9]], **name)


@pytest.mark.netns
def test_a_silent_start_claims_nothing_later(th_env, monkeypatch):
    env, home = th_env
    monkeypatch.setattr(netns, "_PROBE_LIMIT", 1)
    monkeypatch.setattr(netns, "_DNS_DELAY", 0.1)
    peer, device = vpn.ADDRESSES["b"], vpn.device("a")
    offered = {**env, "INTERNAL_IP4_DNS": _MUTE}
    with vpn.vpn(home, offered) as (_, helpers, env):
        a = _identity("a", helpers, env)
        for starting in (True, False):
            result = netns.inspect(
                *a, device, [peer], [], env, dns_name="vpn", starting=starting
            )
            assert result["device"] and "dns" not in result


@pytest.mark.netns
def test_helpers_end_when_openconnect_exits(real_vpn):
    sleeper, helpers, _ = real_vpn
    deadline = time.monotonic() + 2
    sleeper.terminate()
    for helper in helpers.values():
        assert helper.wait(timeout=deadline - time.monotonic()) == 0


@pytest.mark.netns
def test_sigterm_ends_helper_and_removes_tun_device(real_vpn):
    _, helpers, env = real_vpn
    a = _identity("a", helpers, env)
    device = vpn.device("a")
    with _inside_namespace(
        a,
        env,
        f"""
from pathlib import Path
check = lambda: any(line.lstrip().startswith({device + ":"!r})
                    for line in Path("/proc/net/dev").read_text().splitlines())
print(check(), flush=True)
sys.stdin.readline()
print(check(), flush=True)
""",
    ) as child:
        assert _readline(child).strip() == "True"
        helpers["a"].send_signal(signal.SIGTERM)
        assert helpers["a"].wait(timeout=2) == 0
        child.stdin.write("\n")
        child.stdin.flush()
        assert _readline(child).strip() == "False"
    assert netns.inspect(*a, device, [], [], env) is None
    assert netns.read_ready(netns.ready_path("a", env), env) is not None


@pytest.mark.netns
def test_capability_and_host_socket_isolation(th_env):
    env, home = th_env
    with vpn.vpn(home, env) as (_, helpers, real_env):
        assert netns.capability(real_env) == {
            "available": True,
            "reason": None,
            "detail": None,
        }
        helper_inodes = set()
        for helper in helpers.values():
            for fd in Path(f"/proc/{helper.pid}/fd").iterdir():
                target = os.readlink(fd)
                if target.startswith("socket:["):
                    helper_inodes.add(target[len("socket:[") : -1])
        for protocol in ("tcp", "tcp6", "udp", "udp6"):
            table = Path("/proc/net", protocol)
            if table.exists():
                rows = table.read_text().splitlines()[1:]
                assert helper_inodes.isdisjoint(row.split()[9] for row in rows)
