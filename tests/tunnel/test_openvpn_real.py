"""Exercise real OpenVPN only in throwaway user and network namespaces."""

import base64
import ctypes
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from standins.ovpn_server import (
    BANNER,
    DESTINATION_PORT,
    DESTINATIONS,
    ip_program,
    isolated_namespace,
    openvpn_program,
    openvpn_server,
    wait_for,
)

from tunnelholder.errors import ActionFailed
from tunnelholder.tunnel import openvpn, ovpn, ovpn_mgmt

pytestmark = [pytest.mark.netns, pytest.mark.openvpn]

_DEVICE = "th-vpn"
_USERNAME = "vpnU-45d2638e"
_ROUTE_MONITOR = """
import select
import subprocess
import sys
import time

ip, device = sys.argv[1:]
first = True
while True:
    deadline = time.monotonic() + 0.05
    address = subprocess.run(
        [ip, '-4', '-o', 'addr', 'show', 'dev', device],
        capture_output=True, text=True,
    )
    if address.returncode == 0:
        for line in address.stdout.splitlines():
            assert line.split()[3].endswith('/32'), line
    routes = subprocess.check_output([ip, '-4', 'route', 'show'], text=True)
    assert not any(line.startswith('10.8.0.0/24 ') for line in routes.splitlines())
    if first:
        print('ready', flush=True)
        first = False
    if select.select([sys.stdin], [], [], max(0, deadline - time.monotonic()))[0]:
        break
"""
_PROBE = """
import socket
import sys

try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.4) as conn:
        conn.settimeout(0.4)
        with conn.makefile('rb') as stream:
            sys.stdout.buffer.write(stream.readline())
except OSError:
    sys.exit(1)
"""
_SINK = """
import socket
import sys

kind = socket.SOCK_DGRAM if sys.argv[1] == 'udp' else socket.SOCK_STREAM
with socket.socket(socket.AF_INET, kind) as peer:
    peer.bind(('127.0.0.1', 0))
    print(peer.getsockname()[1], flush=True)
    sys.stdin.buffer.read()
"""


@pytest.fixture
def launch_home(th_env):
    _, home = th_env
    # Adopt the daemon the isolated launcher forks, so tests can reap it.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    previous = ctypes.c_int()
    assert prctl(37, ctypes.byref(previous), 0, 0, 0) == 0  # PR_GET_CHILD_SUBREAPER
    assert prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    try:
        yield home
    finally:
        assert prctl(36, previous.value, 0, 0, 0) == 0


class Client:
    def __init__(self, namespace, home):
        self.namespace = namespace
        self.pid_file = home / "vpn.pid"
        self.hook = home / "vpn.up"
        self.sock = home / "vpn.sock"
        self.log = home / "vpn.log"
        self.pid = None
        self.status = None

    def launch(self, profile, choice, username, password):
        profile = ovpn.parse_cleaned(profile, "test OpenVPN input")
        data = ovpn.rewrite_remotes(
            profile.text, profile.remotes, client_credentials=choice == "client"
        )
        if choice == "client":
            # The production feed validates the same values before launch.
            ovpn.build_input("", username, password)
        else:
            data = ovpn.build_input(data, username, password)
        self.hook.write_text(openvpn.hook_text(ip_program(), _DEVICE, DESTINATIONS))
        self.hook.chmod(0o600)
        command = openvpn.arguments(
            "system",
            program=openvpn_program(),
            device=_DEVICE,
            pid_file=self.pid_file,
            log=self.log,
            hook=self.hook,
            addresses=DESTINATIONS,
            version=(2, 6),
            management=(self.sock, "root") if choice == "client" else None,
        )
        self.namespace.run(command, input=data.encode(), capture_output=True)
        self.pid = wait_for(
            lambda: int(self.pid_file.read_text()) if self.pid_file.is_file() else None,
            description="isolated OpenVPN's PID file",
        )

    def alive(self):
        if self.status is None and self.pid is not None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)
        return self.pid is not None and self.status is None

    def kill(self, sig):
        if self.alive():
            os.kill(self.pid, sig)

    def stop(self):
        if self.alive():
            self.kill(signal.SIGINT)
            try:
                wait_for(
                    lambda: not self.alive(), timeout=5, description="OpenVPN shutdown"
                )
            except TimeoutError:
                self.kill(signal.SIGKILL)
                _, status = os.waitpid(self.pid, 0)
                self.status = os.waitstatus_to_exitcode(status)
                raise

    def question(self, *, timeout=10):
        deadline = time.monotonic() + timeout
        conn = ovpn_mgmt.connect(self.sock, deadline, self.alive)
        try:
            for line in ovpn_mgmt.lines(conn, deadline=deadline):
                if ovpn_mgmt.question(line):
                    return conn
        except BaseException:
            conn.close()
            raise
        conn.close()
        raise EOFError("The isolated OpenVPN did not ask for credentials.")

    def answer(self, username, password, *, timeout=10):
        with self.question(timeout=timeout) as conn:
            ovpn_mgmt.answer(conn, username, password, time.monotonic() + 5)

    def text(self):
        return self.log.read_text(errors="replace")

    def probe(self, address):
        result = self.namespace.run(
            [sys.executable, "-c", _PROBE, address, str(DESTINATION_PORT)],
            capture_output=True,
            check=False,
        )
        return result.stdout == BANNER

    def up(self, *, timeout=15):
        wait_for(
            lambda: self.probe(DESTINATIONS[1]),
            timeout=timeout,
            description="destination TCP banner over OpenVPN",
        )

    def ip(self, *args):
        return self.namespace.run(
            [ip_program(), *args], capture_output=True, text=True, check=False
        )


@contextmanager
def _client(namespace, workdir):
    workdir.mkdir(mode=0o700)
    client = Client(namespace, workdir)
    try:
        yield client
    finally:
        client.stop()


@contextmanager
def _observe_routes(namespace):
    with namespace.popen(
        [sys.executable, "-c", _ROUTE_MONITOR, ip_program(), _DEVICE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stdout.readline() == "ready\n"
            yield
        finally:
            _, failure = process.communicate("", timeout=5)
            assert process.returncode == 0, failure


def _profile(server, home, *, extra="", first=None, verb=3):
    text = server.profile().replace("verb 3\n", f"verb {verb}\n")
    if first is not None:
        text = text.replace(
            "\nremote ", f"\nremote {server.address} {first}\nremote ", 1
        )
    path = home / "profile.ovpn"
    path.write_text(extra + text, encoding="utf-8")
    return ovpn.read_profile(path).text


def _password_resident(client, password):
    """Look only for the synthetic password in this test's own child."""
    assert client.alive()
    process = Path("/proc") / str(client.pid)
    patterns = (password.encode(), base64.b64encode(password.encode()))
    maps = (process / "maps").read_text()
    with (process / "mem").open("rb", buffering=0) as memory:
        for row in maps.splitlines():
            columns = row.split()
            if not columns[1].startswith("r") or row.endswith(
                ("[vvar]", "[vvar_vclock]", "[vsyscall]")
            ):
                continue
            begin, end = (int(value, 16) for value in columns[0].split("-"))
            try:
                memory.seek(begin)
                data = memory.read(end - begin)
            except OSError:
                continue
            if any(pattern in data for pattern in patterns):
                return True
    return False


def test_host_routes_through_reconnect_and_address_change(launch_home):
    with (
        isolated_namespace() as namespace,
        openvpn_server(launch_home, exposed_in=namespace, route_delay=5) as server,
        _client(namespace, launch_home / "cl") as client,
        _observe_routes(namespace),
    ):
        client.launch(
            _profile(server, launch_home), "holder", server.username, server.password
        )
        client.up()
        assert client.probe(DESTINATIONS[0])
        first_link = client.ip("-o", "link", "show", "dev", _DEVICE).stdout.split(":")[
            0
        ]
        assert first_link
        assert "10.8.0.20/32" in client.ip("-4", "addr", "show", "dev", _DEVICE).stdout
        for address in DESTINATIONS:
            assert f"dev {_DEVICE}" in client.ip("-4", "route", "get", address).stdout
        assert (
            f"dev {_DEVICE}" not in client.ip("-4", "route", "get", "10.8.0.99").stdout
        )
        assert not client.ip("-4", "route", "show", "default").stdout
        assert (
            "Pushed option removed by filter: 'redirect-gateway def1'" in client.text()
        )
        assert (
            "Pushed option removed by filter: 'dhcp-option DNS 10.8.0.1'"
            in client.text()
        )

        prior_auths = len(server.auth_results)
        client.kill(signal.SIGUSR1)
        wait_for(
            lambda: len(server.auth_results) > prior_auths,
            description="renegotiation after SIGUSR1",
        )
        client.up()
        assert (
            client.ip("-o", "link", "show", "dev", _DEVICE).stdout.split(":")[0]
            == first_link
        )

        server.stop()
        server.start(client_address="10.8.0.30")
        wait_for(
            lambda: (
                "10.8.0.30/32" in client.ip("-4", "addr", "show", "dev", _DEVICE).stdout
            ),
            description="new /32 address after server restart",
        )
        client.up()
        assert client.probe(DESTINATIONS[0])
        assert (
            client.ip("-o", "link", "show", "dev", _DEVICE).stdout.split(":")[0]
            != first_link
        )
        assert not client.ip("-4", "route", "show", "default").stdout

        client.stop()
        assert client.ip("link", "show", "dev", _DEVICE).returncode != 0
        assert f"dev {_DEVICE}" not in client.ip("-4", "route", "show").stdout


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_failover_within_start_budget(launch_home, protocol):
    with (
        isolated_namespace() as namespace,
        openvpn_server(launch_home, protocol=protocol, exposed_in=namespace) as server,
        _client(namespace, launch_home / "cl") as client,
    ):
        # UDP has a silent peer, and TCP has a reserved port without a listener.
        sink = namespace.popen(
            [sys.executable, "-c", _SINK, protocol],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        port = sink.stdout.readline().strip()
        first = f"{port} " + ("udp" if protocol == "udp" else "tcp-client")
        extra = "connect-retry 120\n" if protocol == "tcp" else ""
        try:
            profile = _profile(server, launch_home, extra=extra, first=first)
            deadline = time.monotonic() + openvpn.budget(2)
            client.launch(
                profile.replace("ping-restart 5", "ping-restart 15"),
                "holder",
                server.username,
                server.password,
            )
            client.up(timeout=deadline - time.monotonic())
            assert time.monotonic() < deadline
            expected = "server_poll" if protocol == "udp" else "Connection refused"
            assert expected in client.text()
        finally:
            sink.communicate("", timeout=5)


@pytest.mark.parametrize("choice", ["client", "holder"])
def test_password_residency_and_127_byte_limit(launch_home, choice):
    password = "portable-pass-6f1e-" + "z" * (127 - len("portable-pass-6f1e-"))
    with (
        isolated_namespace() as namespace,
        openvpn_server(launch_home, exposed_in=namespace, password=password) as server,
        _client(namespace, launch_home / "cl") as client,
    ):
        profile = _profile(server, launch_home)
        with pytest.raises(ActionFailed, match="exceeds 127 UTF-8 bytes"):
            client.launch(profile, choice, server.username, password + "z")
        assert not client.log.exists()
        assert client.pid is None
        client.launch(profile, choice, server.username, password)
        if choice == "client":
            # A pending question survives a management client disconnect.
            with client.question():
                pass
            client.answer(server.username, password)
        client.up()
        assert server.auth_results == [True]
        assert _password_resident(client, password) == (choice == "holder")
        for entry in client.log.parent.iterdir():
            if entry.is_file():
                assert password.encode() not in entry.read_bytes()


def test_authentication_after_renegotiation(launch_home):
    with (
        isolated_namespace() as namespace,
        openvpn_server(launch_home, exposed_in=namespace, reneg_sec=20) as server,
        _client(namespace, launch_home / "cl") as client,
    ):
        client.launch(
            _profile(server, launch_home), "client", server.username, server.password
        )
        client.answer(server.username, server.password)
        client.up()
        assert server.auth_results == [True]
        client.answer(server.username, server.password, timeout=30)
        wait_for(
            lambda: server.auth_results == [True, True],
            description="second authentication",
        )
        client.up()
        assert client.alive()


@pytest.mark.parametrize("verb", [3, 4])
def test_auth_rejection_keeps_credentials_out_of_log(launch_home, verb):
    password = f"wrong-{os.urandom(4).hex()}"
    with (
        isolated_namespace() as namespace,
        openvpn_server(launch_home, exposed_in=namespace, username=_USERNAME) as server,
        _client(namespace, launch_home / "cl") as client,
    ):
        client.launch(
            _profile(server, launch_home, verb=verb),
            "client",
            server.username,
            password,
        )
        try:
            client.answer(server.username, password)
        except ovpn_mgmt.Rejected:
            pass
        wait_for(
            lambda: not client.alive(),
            timeout=15,
            description="authentication rejection",
        )
        assert server.auth_results == [False]
        assert "AUTH_FAILED" in client.text()
        assert server.username not in client.text()
        assert password not in client.text()
        assert client.ip("link", "show", "dev", _DEVICE).returncode != 0
