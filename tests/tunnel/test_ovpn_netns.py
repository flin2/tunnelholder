import json
import os
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from standins import ovpn_server as fixture

from tunnelholder.cli import main
from tunnelholder.errors import ConfigError
from tunnelholder.tunnel import netns, ovpn_netns

DEVICE = "th-campus"
REAL = [pytest.mark.netns, pytest.mark.openvpn]


def _command(ready, name="campus"):
    return ("agent", "namespace-openvpn", name, "--ready", str(ready))


def _settings(**changes):
    return {
        "device": DEVICE,
        "program": "/usr/sbin/openvpn",
        "arguments": [],
        "input": "client\n",
        "endpoints": [
            {
                "address": "192.0.2.1",
                "port": 1194,
                "protocol": "udp",
                "inner": "127.0.0.2",
            }
        ],
        **changes,
    }


def test_test_switch_refuses_before_namespace_calls(th_env, monkeypatch, capsys):
    env, _ = th_env
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("TUNNELHOLDER_TEST_NETNS", raising=False)

    def unexpected(*_):
        pytest.fail("the helper attempted a namespace syscall under the test switch")

    for name in ("fork", "unshare", "setns"):
        monkeypatch.setattr(os, name, unexpected, raising=False)
    monkeypatch.setattr(netns, "_libc_call", unexpected)
    ready = netns.ready_path("campus", env)
    with pytest.raises(SystemExit) as stop:
        main(_command(ready))
    assert stop.value.code == 1
    assert capsys.readouterr().err == (
        "The namespace helper does not run under the test switch.\n"
    )
    assert not ready.exists()


@pytest.mark.parametrize(
    "payload",
    [
        "not JSON",
        "[]",
        '{"input": "one", "input": "two"}',
        json.dumps(_settings(extra=None)),
        json.dumps(_settings(input=3)),
        json.dumps(_settings(endpoints=[{"address": "192.0.2.1"}])),
        json.dumps(
            _settings(endpoints=[{**_settings()["endpoints"][0], "port": True}])
        ),
        json.dumps(
            _settings(
                endpoints=[{**_settings()["endpoints"][0], "address": "hostname"}]
            )
        ),
    ],
)
def test_invalid_input_exits_before_writing_ready(th_env, payload):
    env, _ = th_env
    ready = netns.ready_path("campus", env)
    result = subprocess.run(
        [sys.executable, "-m", "tunnelholder", *_command(ready)],
        input=payload,
        env={**env, "TUNNELHOLDER_TEST_NETNS": "real"},
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 2
    assert "Invalid OpenVPN namespace helper input" in result.stderr
    assert not ready.exists()


@pytest.mark.parametrize(
    "name,ready", [("CAMPUS", "/absolute"), ("campus", "relative")]
)
def test_invalid_arguments(run_th, name, ready):
    result = run_th(*_command(ready, name))
    assert result.returncode == 2


def test_refusal_on_other_platform(th_env, monkeypatch, capsys):
    from io import StringIO

    env, _ = th_env
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("TUNNELHOLDER_TEST_NETNS", "real")
    monkeypatch.setattr(sys, "stdin", StringIO(json.dumps(_settings())))
    monkeypatch.setattr(netns.sys, "platform", "darwin")
    monkeypatch.setattr(os, "fork", lambda: pytest.fail("unexpected fork"))
    ready = netns.ready_path("campus", env)
    assert main(_command(ready)) == 1
    assert capsys.readouterr().err.strip().endswith("Namespace mode needs Linux.")
    assert not ready.exists()


def test_invalid_input_problem_code():
    from io import StringIO

    from tunnelholder.tunnel.ovpn_netns import _settings as parse

    with pytest.raises(ConfigError) as failure:
        parse(StringIO("{}"))
    assert failure.value.problems[0].code == "invalid-agent-input"


@pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux socket broker")
def test_pending_connect_does_not_delay_another_reply_or_shutdown(monkeypatch):
    with ExitStack() as resources:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stalled, stall_peer = socket.socketpair()
        for sock in (parent, child, stalled, stall_peer):
            resources.enter_context(sock)
        parent.setblocking(False)
        child.settimeout(2)
        while True:
            try:
                stalled.send(b"q" * 65536, socket.MSG_DONTWAIT)
            except BlockingIOError:
                break

        def connect(endpoint):
            if endpoint.protocol == "tcp":
                return stalled, True
            remote = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            remote.setblocking(False)
            return remote, False

        endpoints = [
            ovpn_netns._Endpoint("192.0.2.10", 1194, "tcp", "127.0.0.2"),
            ovpn_netns._Endpoint("192.0.2.20", 1194, "udp", "127.0.0.3"),
        ]
        monkeypatch.setattr(ovpn_netns, "_connect", connect)
        responses = []
        thread = threading.Thread(
            target=lambda: responses.append(
                ovpn_netns._broker(
                    parent, endpoints, SimpleNamespace(check=lambda: None)
                )
            ),
        )
        thread.start()
        try:
            child.send(ovpn_netns._REQUEST.pack(1, 0))
            child.send(ovpn_netns._REQUEST.pack(2, 1))
            message, [fd], _, _ = socket.recv_fds(child, ovpn_netns._REPLY.size, 1)
            with socket.socket(fileno=fd) as received:
                assert received.type == socket.SOCK_DGRAM
                assert os.get_blocking(received.fileno())
            assert ovpn_netns._REPLY.unpack(message) == (2,)
        finally:
            child.close()
            thread.join(timeout=2)
        assert not thread.is_alive()
        assert responses == ["inner half closed the socket broker"]
        assert stalled.fileno() == -1


def test_broker_refuses_unspecified_address():
    endpoint = ovpn_netns._Endpoint("0.0.0.0", 1194, "udp", "127.0.0.2")
    with pytest.raises(OSError):
        ovpn_netns._connect(endpoint)


@pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux socket broker")
def test_udp_retries_only_on_a_new_datagram_after_refusal():
    with ExitStack() as resources:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        resources.enter_context(parent)
        resources.enter_context(child)
        parent.settimeout(1)
        child.setblocking(False)
        listener = resources.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        listener.bind(("127.0.0.1", 0))
        listener.setblocking(False)
        client = resources.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        remote, server = socket.socketpair(type=socket.SOCK_DGRAM)
        resources.enter_context(remote)
        resources.enter_context(server)
        server.settimeout(1)
        selector = resources.enter_context(selectors.DefaultSelector())
        endpoint = ovpn_netns._Endpoint("192.0.2.10", 1194, "udp", "127.0.0.1")
        relay = ovpn_netns._Relay(selector, child, [listener], [endpoint])
        resources.callback(relay.close)

        def dispatch():
            for key, mask in selector.select(0.2):
                key.data(mask)

        def request(packet):
            client.sendto(packet, listener.getsockname())
            dispatch()
            dispatch()
            token, index = ovpn_netns._REQUEST.unpack(parent.recv(100))
            assert index == 0
            return ovpn_netns._REPLY.pack(token)

        parent.send(request(b"no route"))
        dispatch()
        assert not selector.select(0)
        socket.send_fds(parent, [request(b"route restored")], [remote.fileno()])
        dispatch()
        dispatch()
        assert server.recv(100) == b"route restored"


def test_tcp_backpressure_does_not_block_reverse_direction():
    with ExitStack() as resources:
        left, left_peer = socket.socketpair()
        right, right_peer = socket.socketpair()
        for sock in (left, left_peer, right, right_peer):
            resources.enter_context(sock)
        selector = resources.enter_context(selectors.DefaultSelector())
        right.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        left_peer.settimeout(2)
        right_peer.settimeout(2)
        right.setblocking(False)
        while True:
            try:
                right.send(b"q" * 65536)
            except BlockingIOError:
                break
        right.setblocking(True)

        streams = set()
        flow = ovpn_netns._Stream(selector, left, right, streams)
        left_peer.sendall(b"cannot go through yet")
        right_peer.sendall(b"reverse still works")
        for key, mask in selector.select(0.5):
            key.data(mask)
        for key, mask in selector.select(0.5):
            key.data(mask)
        assert left_peer.recv(100) == b"reverse still works"
        assert flow.sides[1].pending == b"cannot go through yet"

        left_peer.close()
        right_peer.setblocking(False)
        while True:
            try:
                assert right_peer.recv(65536)
            except BlockingIOError:
                break
        right_peer.settimeout(1)
        for key, mask in selector.select(0.5):
            key.data(mask)
        assert right_peer.recv(100) == b"cannot go through yet"
        for key, mask in selector.select(0.5):
            key.data(mask)
        assert not streams


class _Client:
    def __init__(self, home, env, process):
        self.process = process
        self.env = env
        self.ready = netns.ready_path("campus", env)
        self.pid_file = home / "client.pid"
        self.log = home / "client.log"
        self.helper_log = home / "helper.log"

    def up(self, count=1):
        def connected():
            if self.process.poll() is not None:
                pytest.fail(self.logs())
            return (
                self.log.read_text().count("Initialization Sequence Completed") >= count
            )

        try:
            fixture.wait_for(connected, timeout=40, description="VPN initialization")
        except TimeoutError as error:
            pytest.fail(f"{error}\n{self.logs()}")

    @property
    def inner(self):
        return netns.read_ready(self.ready, self.env)["pid"]

    @property
    def vpn(self):
        return int(self.pid_file.read_text())

    def run(self, *argv, **kwargs):
        identity = netns.read_ready(self.ready, self.env)
        return fixture.Namespace(**identity).run(argv, **kwargs)

    def ip(self, *args):
        return json.loads(
            self.run(fixture.ip_program(), "-j", *args, capture_output=True).stdout
        )

    def logs(self):
        return self.helper_log.read_text() + "\n" + self.log.read_text()

    def probe(self, address, result):
        code = """
import socket
import sys

address, result, port, banner = sys.argv[1:]
try:
    with socket.create_connection((address, int(port)), timeout=0.5) as peer:
        with peer.makefile('rb') as stream:
            assert stream.readline().strip() == banner.encode()
except TimeoutError:
    assert result in ('timeout', 'unreachable'), result
except OSError:
    assert result == 'unreachable', result
else:
    assert result == 'reachable', result
"""
        self.run(
            sys.executable,
            "-c",
            code,
            address,
            result,
            str(fixture.DESTINATION_PORT),
            fixture.BANNER.decode().strip(),
        )


@contextmanager
def _client(home, env, server, *, wrong_password=False):
    env = {**env, "TUNNELHOLDER_TEST_NETNS": "real"}
    ready = netns.ready_path("campus", env)
    log = home / "client.log"
    log.touch()
    pid_file = home / "client.pid"
    args = [
        "--config",
        "stdin",
        "--script-security",
        "1",
        "--dev",
        DEVICE,
        "--dev-type",
        "tun",
        "--disable-dco",
        "--route-nopull",
    ]
    for address in fixture.DESTINATIONS:
        args.extend(["--route", address, "255.255.255.255"])
    args.extend(
        ["--server-poll-timeout", "10", "--connect-retry", "1", "--persist-tun"]
    )
    for family in (
        "ifconfig-ipv6",
        "route-ipv6",
        "redirect-gateway",
        "dhcp-option",
        "dns",
    ):
        args.extend(["--pull-filter", "ignore", family])
    args.extend(
        ["--auth-retry", "none", "--writepid", str(pid_file), "--log-append", str(log)]
    )
    settings = _settings(
        program=fixture.openvpn_program(),
        arguments=args,
        input=(
            server.profile("127.0.0.2", asks_credentials=False)
            + "<auth-user-pass>\n"
            + f"{server.username}\n"
            + (f"wrong-{server.password}" if wrong_password else server.password)
            + "\n</auth-user-pass>\n"
        ),
        endpoints=[
            {
                "address": server.address,
                "port": server.port,
                "protocol": server.protocol,
                "inner": "127.0.0.2",
            },
        ],
    )

    with (
        (home / "helper.log").open("w") as helper_log,
        subprocess.Popen(
            [sys.executable, "-m", "tunnelholder", *_command(ready)],
            env=env,
            stdin=subprocess.PIPE,
            stdout=helper_log,
            stderr=helper_log,
            start_new_session=True,
            text=True,
        ) as process,
    ):
        client = _Client(home, env, process)
        try:
            with process.stdin:
                json.dump(settings, process.stdin)
            yield client
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)


def _outer_sockets(client):
    sockets = set()
    for pid in (client.process.pid, client.inner, client.vpn):
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                target = fd.readlink().as_posix()
            except FileNotFoundError:
                continue
            if target.startswith("socket:["):
                sockets.add(target.removeprefix("socket:[").removesuffix("]"))

    rows = []
    for protocol in ("tcp", "tcp6", "udp", "udp6"):
        table = Path("/proc/net", protocol)
        if table.exists():
            for line in table.read_text().splitlines()[1:]:
                fields = line.split()
                if fields[9] in sockets:
                    rows.append((protocol, fields[2], fields[3]))
    return rows


@pytest.mark.parametrize(
    "protocol", [pytest.param(name, marks=REAL) for name in ("udp", "tcp")]
)
def test_namespace_tunnel_routes_transport_and_reconnect(th_env, protocol):
    env, home = th_env
    with (
        fixture.openvpn_server(home, protocol=protocol) as server,
        _client(home, env, server) as client,
    ):
        client.up()
        assert {row["ifname"] for row in client.ip("link", "show")} == {"lo", DEVICE}
        routes = {row["dst"]: row["dev"] for row in client.ip("-4", "route", "show")}
        assert "default" not in routes
        assert all(routes[address] == DEVICE for address in fixture.DESTINATIONS)
        assert not any(row["addr_info"] for row in client.ip("-6", "addr", "show"))
        for address in fixture.DESTINATIONS:
            client.probe(address, "reachable")
        client.probe("10.8.0.99", "unreachable")
        assert server.auth_results == [True]
        assert all(
            server.password.encode() not in file.read_bytes()
            for file in home.rglob("*")
            if file.is_file() and not file.is_symlink()
        )
        exe = Path(f"/proc/{client.vpn}/exe").readlink()
        assert exe.name == "openvpn" and exe.is_file()
        address_hex = struct.unpack("=I", socket.inet_aton(server.address))[0]
        peer = f"{address_hex:08X}:{server.port:04X}"
        assert _outer_sockets(client) == [(protocol, peer, "01")]

        server.stop()
        client.probe(fixture.DESTINATIONS[1], "timeout")
        assert client.ip("link", "show", "dev", DEVICE)
        server.start()
        client.up(count=2)
        client.probe(fixture.DESTINATIONS[1], "reachable")
        assert server.auth_results == [True, True]


@pytest.mark.parametrize(
    "target", [pytest.param(name, marks=REAL) for name in ("vpn", "inner", "outer")]
)
def test_each_shutdown_reaps_all_processes(th_env, target):
    env, home = th_env
    with fixture.openvpn_server(home) as server, _client(home, env, server) as client:
        client.up()
        pids = {"vpn": client.vpn, "inner": client.inner, "outer": client.process.pid}
        os.kill(pids[target], signal.SIGTERM)
        assert client.process.wait(timeout=2) == 0, client.logs()
        assert all(
            netns.process_start(pid, client.env) is None for pid in pids.values()
        )
        assert client.ready.exists()
        reason = "OpenVPN exited" if target == "vpn" else "SIGTERM"
        assert reason in client.helper_log.read_text()
        assert (
            client.helper_log.read_text()
            .splitlines()[-1]
            .startswith("OpenVPN namespace outer half ended:")
        )


@pytest.mark.netns
@pytest.mark.openvpn
def test_wrong_password_ends_both_halves(th_env):
    env, home = th_env
    with (
        fixture.openvpn_server(home) as server,
        _client(home, env, server, wrong_password=True) as client,
    ):
        fixture.wait_for(client.ready.exists, description="namespace helper ready file")
        fixture.wait_for(
            lambda: client.pid_file.exists() and client.pid_file.stat().st_size,
            description="OpenVPN PID",
        )
        pids = (client.vpn, client.inner)
        assert client.process.wait(timeout=5) == 0, client.logs()
        assert "AUTH_FAILED" in client.log.read_text()
        assert server.auth_results == [False]
        assert all(netns.process_start(pid, client.env) is None for pid in pids)


@pytest.mark.netns
@pytest.mark.openvpn
def test_server_exposed_in_named_namespace(th_env):
    _, home = th_env
    with (
        fixture.isolated_namespace() as exposed,
        fixture.openvpn_server(
            home, protocol="tcp", exposed_in=exposed, route_delay=1
        ) as server,
    ):
        args = [
            fixture.openvpn_program(),
            "--config",
            "stdin",
            "--dev",
            DEVICE,
            "--dev-type",
            "tun",
            "--disable-dco",
            "--route-nopull",
            "--server-poll-timeout",
            "10",
            "--connect-retry",
            "1",
            "--persist-tun",
        ]
        profile = server.profile(asks_credentials=False)
        auth = (
            f"<auth-user-pass>\n{server.username}\n{server.password}\n"
            "</auth-user-pass>\n"
        )
        log = home / "named-client.log"
        with log.open("w") as output:
            client = exposed.popen(
                args, stdin=subprocess.PIPE, stdout=output, text=True
            )
            try:
                with client.stdin:
                    client.stdin.write(profile + auth)

                def address_is_configured(count):
                    result = exposed.run(
                        [
                            fixture.ip_program(),
                            "-j",
                            "-4",
                            "addr",
                            "show",
                            "dev",
                            DEVICE,
                        ],
                        check=False,
                        capture_output=True,
                    )
                    if client.poll() is not None:
                        pytest.fail(log.read_text())
                    if (
                        result.returncode
                        or log.read_text().count("Initialization Sequence Completed")
                        < count
                    ):
                        return False
                    [interface] = json.loads(result.stdout)
                    return any(
                        info["local"] == server.client_address
                        for info in interface["addr_info"]
                    )

                fixture.wait_for(
                    lambda: address_is_configured(1), description="first client address"
                )
                assert server.auth_results == [True]
                server.stop()
                server.start(client_address="10.8.0.30")
                fixture.wait_for(
                    lambda: address_is_configured(2),
                    description="changed client address",
                )
                assert server.auth_results == [True, True]
            finally:
                fixture._stop(client)
