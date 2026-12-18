"""A real OpenVPN server and TCP destinations in a private test namespace."""

import hashlib
import hmac
import json
import os
import secrets
import select
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from tunnelholder.tunnel import netns, ovpn_netns

DESTINATIONS = ("10.8.0.1", "10.99.0.5")
DESTINATION_PORT = 2222
BANNER = b"SSH-2.0-OpenVPN-test\r\n"
_SERVER_PORT = 1194
_TRANSPORT_ADDRESS = "127.0.0.1"
_SCRIPT = Path(__file__).resolve()


def ip_program():
    return shutil.which("ip", path="/usr/sbin:/sbin")


def openvpn_program():
    return os.path.abspath(shutil.which(os.environ["TUNNELHOLDER_TEST_OPENVPN"]))


def _command(action, *args):
    return [sys.executable, str(_SCRIPT), action, *map(str, args)]


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
    process.wait()


def wait_for(check, *, timeout=15, description="condition"):
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out waiting for {description}.")
        time.sleep(0.05)


def _ready(process):
    if select.select([process.stdout], [], [], 10)[0]:
        line = process.stdout.readline().strip()
        if line:
            process.stdout.close()
            return line
    raise RuntimeError(f"Test process {process.args!r} did not become ready.")


@dataclass(frozen=True)
class Namespace:
    pid: int
    pid_start: str

    def _join_command(self, argv):
        return _command("_join", self.pid, self.pid_start, *argv)

    def popen(self, argv, **kwargs):
        return subprocess.Popen(self._join_command(argv), **kwargs)

    def run(self, argv, **kwargs):
        kwargs.setdefault("timeout", 15)
        kwargs.setdefault("check", True)
        return subprocess.run(self._join_command(argv), **kwargs)


@contextmanager
def isolated_namespace():
    """Hold a private namespace with loopback up and run commands in it."""
    with subprocess.Popen(
        _command("_namespace", ip_program()),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            yield Namespace(process.pid, _ready(process))
        finally:
            _stop(process)


def _pki(workdir):
    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=workdir, capture_output=True, check=True, timeout=10
        )

    openssl(
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-subj",
        "/CN=Test CA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
    )
    for role in ("server", "client"):
        extensions = workdir / f"{role}.ext"
        extensions.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
            f"extendedKeyUsage={role}Auth\nsubjectAltName=DNS:{role}\n"
        )
        openssl(
            "req",
            "-new",
            "-newkey",
            "ed25519",
            "-nodes",
            "-subj",
            f"/CN={role}",
            "-keyout",
            f"{role}.key",
            "-out",
            f"{role}.csr",
        )
        openssl(
            "x509",
            "-req",
            "-in",
            f"{role}.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            f"{role}.crt",
            "-extfile",
            extensions.name,
            "-days",
            "1",
        )


def _quote(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _digest(username, password):
    return hashlib.sha256(json.dumps([username, password]).encode()).hexdigest()


class Server:
    def __init__(
        self,
        workdir,
        namespace,
        protocol,
        username,
        passwords,
        route_delay,
        client_address,
        reneg_sec,
    ):
        self.workdir = workdir
        self.namespace = namespace
        self.protocol = protocol
        self.username = username
        self.password = passwords[0]
        self.client_address = client_address
        self.address = _TRANSPORT_ADDRESS
        self.port = None
        self.process = None
        self.log = self.workdir / "server.log"
        self._client_dir = self.workdir / "ccd"
        self._client_dir.mkdir()
        self._auth_log = self.workdir / "auth.log"
        self._auth_log.touch()
        self._config = self.workdir / "server.conf"
        self._write_config(passwords, route_delay, reneg_sec)

    def _write_config(self, passwords, route_delay, reneg_sec):
        (self.workdir / "verify.py").symlink_to(_SCRIPT)
        (self.workdir / "auth.hashes").write_text(
            "\n".join(_digest(self.username, password) for password in passwords),
            encoding="ascii",
        )
        check = f"{_quote(sys.executable)} verify.py _verify auth.log auth.hashes"
        proto = "tcp-server" if self.protocol == "tcp" else "udp"
        lines = [
            "dev th-server",
            "dev-type tun",
            "disable-dco",
            f"local {_TRANSPORT_ADDRESS}",
            f"port {_SERVER_PORT}",
            f"proto {proto}",
            "topology subnet",
            "server 10.8.0.0 255.255.255.0",
            'push "redirect-gateway def1"',
            'push "dhcp-option DNS 10.8.0.1"',
            f"ca {_quote(self.workdir / 'ca.crt')}",
            f"cert {_quote(self.workdir / 'server.crt')}",
            f"key {_quote(self.workdir / 'server.key')}",
            "dh none",
            "verify-client-cert none",
            "username-as-common-name",
            "duplicate-cn",
            f"client-config-dir {_quote(self._client_dir)}",
            "script-security 3",
            f"auth-user-pass-verify {_quote(check)} via-env",
            "ping 1",
            "ping-restart 5",
            "verb 3",
        ]
        if route_delay is not None:
            lines.append(f'push "route-delay {route_delay}"')
        if reneg_sec is not None:
            lines.append(f"reneg-sec {reneg_sec}")
        self._config.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @property
    def auth_results(self):
        return [line == "accepted" for line in self._auth_log.read_text().splitlines()]

    def profile(self, address=None, port=None, *, asks_credentials=True):
        """Return a profile with inline certificates and the selected remote."""
        proto = "tcp-client" if self.protocol == "tcp" else "udp"
        lines = [
            "client",
            "nobind",
            "remote-cert-tls server",
            f"remote {address or self.address} {port or self.port} {proto}",
            "persist-key",
            "persist-tun",
            "ping 1",
            "ping-restart 5",
            "verb 3",
        ]
        if asks_credentials:
            lines.append("auth-user-pass")
        for tag, file in (
            ("ca", "ca.crt"),
            ("cert", "client.crt"),
            ("key", "client.key"),
        ):
            lines.extend(
                [f"<{tag}>", (self.workdir / file).read_text().rstrip(), f"</{tag}>"]
            )
        return "\n".join(lines) + "\n"

    def start(self, *, client_address=None):
        if self.process is not None:
            raise RuntimeError("Stop the test server before starting it again.")
        if client_address is not None:
            self.client_address = client_address
        (self._client_dir / self.username).write_text(
            f"ifconfig-push {self.client_address} 255.255.255.0\n", encoding="ascii"
        )
        self.log.write_text("", encoding="ascii")
        self.process = self.namespace.popen(
            [
                openvpn_program(),
                "--config",
                str(self._config),
                "--log-append",
                str(self.log),
            ],
            stdin=subprocess.DEVNULL,
            cwd=self.workdir,
        )

        def up():
            text = self.log.read_text()
            if self.process.poll() is not None:
                raise RuntimeError(f"Test OpenVPN server exited:\n{text}")
            return "Initialization Sequence Completed" in text

        wait_for(up, description=f"OpenVPN server at {self.log}")

    def stop(self):
        if self.process is not None:
            _stop(self.process)
            self.process = None


@contextmanager
def openvpn_server(
    workdir,
    *,
    protocol="udp",
    exposed_in=None,
    route_delay=None,
    client_address="10.8.0.20",
    reneg_sec=None,
    username="user",
    password=None,
    passwords=None,
):
    """Expose a private OpenVPN server on loopback, optionally in another namespace."""
    if protocol not in ("tcp", "udp"):
        raise ValueError("Expected udp or tcp.")
    if not username or Path(username).name != username or username in (".", ".."):
        raise ValueError(
            "Expected a test username valid as a client configuration file."
        )
    if passwords is not None and (password is not None or not passwords):
        raise ValueError("Pass one password or a nonempty sequence of passwords.")
    if passwords is None:
        passwords = (secrets.token_hex(24) if password is None else password,)

    with (
        tempfile.TemporaryDirectory(dir=workdir, prefix="ovpn-") as directory,
        isolated_namespace() as namespace,
        ExitStack() as resources,
    ):
        directory = Path(directory).absolute()
        _pki(directory)
        namespace.run(
            [ip_program(), "addr", "add", f"{DESTINATIONS[1]}/32", "dev", "lo"]
        )
        server = Server(
            directory,
            namespace,
            protocol,
            username,
            tuple(passwords),
            route_delay,
            client_address,
            reneg_sec,
        )
        resources.callback(server.stop)
        server.start()
        banners = namespace.popen(
            _command("_banners"), stdout=subprocess.PIPE, text=True
        )
        resources.callback(_stop, banners)
        _ready(banners)
        forward = subprocess.Popen(
            _command(
                "_forward",
                protocol,
                namespace.pid,
                namespace.pid_start,
                exposed_in.pid if exposed_in else 0,
                exposed_in.pid_start if exposed_in else "-",
            ),
            stdout=subprocess.PIPE,
            text=True,
        )
        resources.callback(_stop, forward)
        server.port = int(_ready(forward))
        yield server


def _socket_in(namespace, factory):
    if namespace is None:
        return factory()
    with ExitStack() as resources:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        resources.enter_context(parent)
        resources.enter_context(child)
        pid = os.fork()
        if pid == 0:
            parent.close()
            try:
                netns.join(namespace.pid, namespace.pid_start, {})
                with factory() as sock:
                    socket.send_fds(child, [b"socket"], [sock.fileno()])
            except (OSError, netns.ActionFailed) as error:
                child.send(str(error).encode())
            finally:
                os._exit(0)
        child.close()
        try:
            data, fds, _, _ = socket.recv_fds(parent, 1024, 1, socket.MSG_CMSG_CLOEXEC)
        finally:
            os.waitpid(pid, 0)
        if not fds:
            raise OSError(
                data.decode() or "Could not open a socket in the test namespace."
            )
        return socket.socket(fileno=fds[0])


def _transport_socket(kind, *, connect):
    sock = socket.socket(socket.AF_INET, kind)
    try:
        if connect:
            sock.settimeout(1)
            sock.connect((_TRANSPORT_ADDRESS, _SERVER_PORT))
        else:
            sock.bind((_TRANSPORT_ADDRESS, 0))
            if kind == socket.SOCK_STREAM:
                sock.listen()
        sock.setblocking(True)
        return sock
    except BaseException:
        sock.close()
        raise


def _forward(protocol, server, exposed):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with ExitStack() as resources:
        local = resources.enter_context(
            _socket_in(exposed, lambda: _transport_socket(kind, connect=False))
        )
        selector = resources.enter_context(selectors.DefaultSelector())

        def connect():
            return _socket_in(server, lambda: _transport_socket(kind, connect=True))

        if protocol == "udp":
            remote = resources.enter_context(connect())
            ovpn_netns._Datagrams(selector, local, remote)
        else:
            streams = set()

            def accept(_):
                incoming, _ = local.accept()
                try:
                    remote = connect()
                except OSError:
                    incoming.close()
                else:
                    ovpn_netns._Stream(selector, incoming, remote, streams)

            selector.register(local, selectors.EVENT_READ, accept)
        print(local.getsockname()[1], flush=True)
        while True:
            for key, mask in selector.select():
                key.data(mask)


def _banners():
    with ExitStack() as resources:
        listeners = []
        for address in DESTINATIONS:
            sock = resources.enter_context(socket.socket())
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, DESTINATION_PORT))
            sock.listen()
            listeners.append(sock)
        print("ready", flush=True)
        while True:
            readers, _, _ = select.select(listeners, [], [])
            for listener in readers:
                peer, _ = listener.accept()
                with peer:
                    try:
                        peer.sendall(BANNER)
                    except (BrokenPipeError, ConnectionResetError):
                        pass


def _verify(log, hashes):
    auth = Path(log)
    count = auth.read_text().splitlines().count("accepted")
    expected = hashes[min(count, len(hashes) - 1)]
    accepted = hmac.compare_digest(
        expected, _digest(os.environ.get("username"), os.environ.get("password"))
    )
    with auth.open("a", encoding="ascii") as stream:
        stream.write("accepted\n" if accepted else "refused\n")
    return 0 if accepted else 1


def _main(action, *args):
    if action == "_namespace":
        netns._unshare()
        subprocess.run([args[0], "link", "set", "lo", "up"], check=True)
        print(netns.process_start(os.getpid(), {}), flush=True)
        sys.stdin.read()
    elif action == "_join":
        pid, start, program, *arguments = args
        netns.join(int(pid), start, {})
        os.execvpe(program, [program, *arguments], os.environ)
    elif action == "_verify":
        raise SystemExit(_verify(args[0], Path(args[1]).read_text().splitlines()))
    elif action == "_forward":
        protocol, pid, start, exposed_pid, exposed_start = args
        server = Namespace(int(pid), start)
        exposed = (
            Namespace(int(exposed_pid), exposed_start) if exposed_pid != "0" else None
        )
        _forward(protocol, server, exposed)
    elif action == "_banners":
        _banners()
    else:
        raise ValueError(action)


if __name__ == "__main__":
    _main(*sys.argv[1:])
