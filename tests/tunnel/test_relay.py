import errno
import os
import select
import shlex
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
from standins import vpn

from tunnelholder import paths
from tunnelholder.cli import COMMANDS, build_parser
from tunnelholder.errors import ConfigError
from tunnelholder.holder import records
from tunnelholder.tunnel import netns, relay

_HOST = "login.example.edu"
_STOPPED = b"Tunnel 'campus' stopped.\n"
_MISSING = (
    "Tunnel 'campus' is not running on this holder. Run th tunnel up campus --on lab."
)


def _command(port, *, host=_HOST, name="campus", holder="lab"):
    return ("agent", "relay", "--holder", holder, name, host, str(port))


def _record(env, home, pid, helper, addresses):
    record = records.make_record(
        {"name": "campus", "hosts": [_HOST]},
        pid=pid,
        executable=home / "bin/openconnect",
        interface="th-a",
        pid_file=home / "openconnect.pid",
        log=home / "campus.log",
        user="alice",
        client="test",
        mode="namespace" if helper else "system",
        helper=helper,
        addresses={_HOST: addresses} if helper else None,
        env=env,
    )
    records.write(record, env)
    return record


@pytest.fixture
def running_tunnel(th_env, calls):
    env, home = th_env
    paths.private_dir(paths.state_dir(env))

    def start(addresses, *, system=False):
        ready = netns.ready_path("campus", env)
        pid_file = home / "openconnect.pid"
        script = shlex.join(
            [
                "exec",
                "th",
                "agent",
                "namespace",
                "campus",
                "127.0.0.1",
                "--device",
                "th-a",
                "--ready",
                str(ready),
            ]
        )
        mode_args = (
            ["--interface", "th-a"] if system else ["--script-tun", "--script", script]
        )
        subprocess.run(
            ["openconnect", *mode_args, "--pid-file", pid_file, "vpn.example"],
            env=env,
            timeout=5,
            check=True,
        )
        helper = netns.read_ready(ready, env)
        assert (helper is None) == system
        return _record(env, home, int(pid_file.read_text()), helper, addresses)

    yield start
    assert all(call["program"] != "sudo" for call in calls())


@pytest.fixture
def listener():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(5)
        yield server, server.getsockname()[1]


@contextmanager
def _process(argv, env, *, stdout=subprocess.PIPE):
    with subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.PIPE,
        stdout=stdout,
        stderr=subprocess.PIPE,
        bufsize=0,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)


def _module_command(port, **kwargs):
    return [sys.executable, "-m", "tunnelholder", *_command(port, **kwargs)]


def _read(stream, count):
    fd = stream if isinstance(stream, int) else stream.fileno()
    deadline = time.monotonic() + 5
    data = b""
    while len(data) < count:
        assert select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]
        chunk = os.read(fd, count - len(data))
        assert chunk, f"Unexpected EOF after {data!r}"
        data += chunk
    return data


def test_copies_bytes_in_address_order_and_half_closes(
    th_env, listener, running_tunnel
):
    env, _ = th_env
    server, port = listener
    addresses = ["127.0.0.1"]
    with socket.socket() as refused:
        try:
            refused.bind(("127.0.0.2", port))
        except OSError as error:
            if error.errno != errno.EADDRNOTAVAIL:
                raise
        else:
            # Try the non-listening address first on hosts that have it.
            addresses.insert(0, "127.0.0.2")
        running_tunnel(addresses)
        request, response = b"\x00\xffSSH to server\n", b"SSH from server\r\n\xfe"
        with _process(_module_command(port, host=_HOST.upper()), env) as child:
            client, _ = server.accept()
            with client:
                child.stdin.write(request)
                child.stdin.close()
                assert _read(client, len(request)) == request
                assert select.select([client], [], [], 5)[0]
                assert client.recv(1) == b""
                client.sendall(response)
            assert _read(child.stdout, len(response)) == response
            assert child.wait(timeout=2) == 0
            assert child.stdout.read() == child.stderr.read() == b""


@pytest.mark.parametrize(
    "fault",
    ["missing", "gone", "mismatch", "system", "helper-gone", "host", "join", "connect"],
)
def test_refusals(th_env, state, run_th, running_tunnel, listener, fault):
    env, home = th_env
    server, port = listener
    expected, host = _MISSING, _HOST
    if fault != "missing":
        addresses = ["127.0.0.2"] if fault == "connect" else ["127.0.0.1"]
        record = running_tunnel(addresses, system=fault == "system")
        helper = record["helper"]
        if fault == "gone":
            state.signal([str(record["pid"])], "TERM")
        elif fault == "mismatch":
            process = home / "proc" / str(record["pid"])
            (process / "cmdline").write_bytes(b"openconnect\0")
            path = netns.ready_path("campus", env).with_suffix(".json")
            expected = (
                f"Tunnel 'campus' has a process identity mismatch. Inspect {path}."
            )
        elif fault == "system":
            expected = (
                "Tunnel 'campus' runs in system mode on this holder. "
                "Run th tunnel down campus --on lab first."
            )
        elif fault == "helper-gone":
            record["helper"] = {**helper, "pid_start": "0"}
            records.write(record, env)
        elif fault == "host":
            host = "127.0.0.1"
            expected = (
                "Host '127.0.0.1' is not carried by tunnel 'campus'. "
                "Run th tunnel up campus --on lab --replace."
            )
        elif fault == "join":
            state.update(lambda data: data["namespaces"].pop(str(helper["pid"])))
        elif fault == "connect":
            expected = f"Cannot connect to {_HOST}:{port} through tunnel 'campus'."

    result = run_th(*_command(port, host=host))
    assert (result.returncode, result.stdout, result.stderr) == (1, "", expected + "\n")
    assert not select.select([server], [], [], 0)[0]


def test_openvpn_refuses_an_uncarried_host(th_env, state, run_th, calls):
    env, home = th_env
    executable = home / "bin/openvpn"
    pid_file = home / "campus.pid"

    def processes(data):
        pid = state.start_process(
            data, [str(executable), "--dev", "th-a", "--writepid", str(pid_file)]
        )
        helper = state.start_process(data, ["namespace-openvpn"])
        return int(pid), {"pid": int(helper), "pid_start": helper}

    pid, helper = state.update(processes)
    record = records.make_record(
        {"name": "campus", "kind": "openvpn", "hosts": [_HOST]},
        pid=pid,
        executable=executable,
        interface="th-a",
        pid_file=pid_file,
        log=home / "campus.log",
        user="alice",
        client="test",
        mode="namespace",
        helper=helper,
        addresses={_HOST: ["127.0.0.1"]},
        request="a" * 24,
        env=env,
    )
    records.write(record, env)

    result = run_th(*_command(22, host="other.example.edu"))
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "Host 'other.example.edu' is not carried by tunnel 'campus'. "
        "Run th tunnel down campus --on lab, then th tunnel up campus --on lab.\n"
    )
    assert calls() == []


@pytest.mark.parametrize(
    "changes",
    [
        {"holder": "!"},
        {"name": "../campus"},
        {"host": "login\nexample"},
        {"port": 0},
        {"port": 65536},
        {"port": "not-a-number"},
    ],
)
def test_invalid_relay_arguments(run_th, changes):
    argv = _command(**{"port": 22, **changes})
    args = build_parser(COMMANDS).parse_args(argv)
    with pytest.raises(ConfigError) as error:
        relay._arguments(args)
    assert error.value.problems[0].code == "invalid-agent-input"
    result = run_th(*argv)
    assert result.returncode == 2 and result.stdout == ""
    assert len(result.stderr.splitlines()) == 1


def test_does_not_import_client_modules(th_env):
    env, _ = th_env
    result = subprocess.run(
        [sys.executable, "-X", "importtime", "-m", "tunnelholder", *_command(22)],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 1 and result.stdout == ""
    assert result.stderr.splitlines()[-1] == _MISSING
    excluded = ("holder.interface", "ssh", "sight", "tunnel.openconnect", "config")
    modules = [
        line.rpartition("|")[2].strip()
        for line in result.stderr.splitlines()
        if line.startswith("import time:")
    ]
    assert "tunnelholder.holder.records" in modules
    for name in excluded:
        module = f"tunnelholder.{name}"
        assert not any(
            word == module or word.startswith(module + ".") for word in modules
        )


@pytest.mark.parametrize("full_output", [False, True])
def test_helper_stops_idle_or_backpressured_relay(
    th_env, running_tunnel, state, listener, full_output
):
    env, _ = th_env
    server, port = listener
    record = running_tunnel(["127.0.0.1"])
    helper = record["helper"]
    reader, writer = os.pipe()
    try:
        if full_output:
            os.set_blocking(writer, False)
            with pytest.raises(BlockingIOError):
                while True:
                    os.write(writer, b"x" * 4096)
            with pytest.raises(BlockingIOError):
                while True:
                    os.write(writer, b"x")
            os.set_blocking(writer, True)
        with _process(_module_command(port), env, stdout=writer) as child:
            client, _ = server.accept()
            with client:
                client.sendall(b"a")
                if not full_output:
                    assert _read(reader, 1) == b"a"
                child.stdin.write(b"b")
                assert _read(client, 1) == b"b"
                assert state.signal([str(helper["pid"])], "TERM") == 0
                assert child.wait(timeout=2) == 1
                assert child.stderr.read() == _STOPPED
    finally:
        os.close(writer)
        os.close(reader)


def test_helper_stops_pending_connect(th_env, running_tunnel, state):
    env, _ = th_env
    record = running_tunnel(["127.0.0.1"])
    child_code = """
import errno, os, socket, sys
from tunnelholder.cli import main
from tunnelholder.tunnel import relay

# A full socket has no write readiness, like TCP waiting for a SYN reply.
sock, peer = socket.socketpair()
sock.setblocking(False)
try:
    while True:
        sock.send(b"x" * 4096)
except BlockingIOError:
    pass

class Pending:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        sock.close()
    fileno = sock.fileno
    setblocking = sock.setblocking
    def connect_ex(self, address):
        assert address == ("127.0.0.1", 22)
        os.write(1, b"pending")
        return errno.EINPROGRESS

relay.socket.socket = lambda *_: Pending()
raise SystemExit(main(sys.argv[1:]))
"""
    argv = [sys.executable, "-c", child_code, *_command(22)]
    with _process(argv, env) as child:
        assert _read(child.stdout, len(b"pending")) == b"pending"
        assert child.poll() is None
        assert state.signal([str(record["helper"]["pid"])], "TERM") == 0
        assert child.wait(timeout=2) == 1
        assert child.stderr.read() == _STOPPED


@pytest.mark.netns
def test_relay_crosses_real_namespaces_and_stops_with_helper(th_env):
    env, home = th_env
    paths.private_dir(paths.state_dir(env))
    with vpn.vpn(home, env) as (sleeper, helpers, real_env):
        a, b = (
            netns.read_ready(netns.ready_path(side, real_env), real_env)
            for side in "ab"
        )
        assert a is not None and b is not None
        assert a["pid"] == helpers["a"].pid and b["pid"] == helpers["b"].pid
        _record(real_env, home, sleeper.pid, a, [vpn.ADDRESSES["b"]])
        listener_code = f"""
import socket, sys
from tunnelholder.tunnel.netns import join
join({b["pid"]}, {b["pid_start"]!r})
with socket.socket() as server:
    server.bind(({vpn.ADDRESSES["b"]!r}, 0))
    server.listen()
    server.settimeout(5)
    print(server.getsockname()[1], flush=True)
    client, _ = server.accept()
    with client:
        client.settimeout(5)
        data = client.makefile("rb").readline()
        client.sendall(data[::-1])
        sys.stdin.read()
"""
        with _process([sys.executable, "-c", listener_code], real_env) as listener:
            assert select.select([listener.stdout], [], [], 5)[0]
            port = int(listener.stdout.readline())
            with _process(_module_command(port), real_env) as child:
                child.stdin.write(b"\x00\xfeSSH\n")
                assert _read(child.stdout, 6) == b"\nHSS\xfe\x00"
                helpers["a"].send_signal(signal.SIGTERM)
                assert child.wait(timeout=2) == 1
                assert child.stdout.read() == b""
                assert child.stderr.read() == _STOPPED

        for args in (_command(port, name="Campus"), _command(65536)):
            result = subprocess.run(
                [sys.executable, "-m", "tunnelholder", *args],
                env=real_env,
                capture_output=True,
                timeout=5,
                check=False,
            )
            assert result.returncode == 2
