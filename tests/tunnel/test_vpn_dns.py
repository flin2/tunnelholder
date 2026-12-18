import socket
import struct
from contextlib import contextmanager
from ipaddress import IPv4Address

import pytest

from tunnelholder.errors import ActionFailed, Problem
from tunnelholder.tunnel import vpn_dns

_DEVICE = "th-test"
_SERVERS = ("192.0.2.53", "192.0.2.54")
_HOST = "lookup.example"
_OWNER = b"\xc0\x0c"


def _wire(host):
    return (
        b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
        + b"\0"
    )


def _reply(
    query,
    answers=(),
    *,
    flags=0x8180,
    question=None,
    extra=(),
    answer_count=None,
    identifier=None,
):
    header = struct.pack(
        "!6H",
        int.from_bytes(query[:2]) if identifier is None else identifier,
        flags,
        1,
        len(answers) if answer_count is None else answer_count,
        0,
        len(extra),
    )
    return (
        header
        + (query[12:] if question is None else question)
        + b"".join((*answers, *extra))
    )


def _rr(kind, data, owner=_OWNER, record_class=1):
    return owner + struct.pack("!HHIH", kind, record_class, 60, len(data)) + data


def _a(address, owner=_OWNER):
    return _rr(1, IPv4Address(address).packed, owner)


@pytest.fixture
def dns(monkeypatch):
    attempts = []
    monkeypatch.setattr(socket, "SO_BINDTODEVICE", 25, raising=False)

    def unexpected(*args, **kwargs):
        pytest.fail("VPN DNS attempted system resolution")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket, "create_connection", unexpected)

    class Socket:
        def __init__(self, family, kind):
            assert family == socket.AF_INET
            self.kind = kind
            self.bound = False
            self.closed = False
            self.server = None
            self.timeouts = []
            self.read_timeouts = []
            self.query = None
            attempts.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.closed = True

        def setsockopt(self, level, option, value):
            assert self.server is None
            assert (level, option, value) == (
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                _DEVICE.encode() + b"\0",
            )
            if setup["bind_error"]:
                raise PermissionError
            self.bound = True

        def settimeout(self, timeout):
            assert timeout > 0
            self.timeouts.append(timeout)

        def connect(self, peer):
            assert self.bound and self.timeouts
            self.server, port = peer
            assert (self.server in _SERVERS) and port == 53

        def sendall(self, data):
            assert self.server
            if self.kind == socket.SOCK_STREAM:
                assert int.from_bytes(data[:2]) == len(data) - 2
                data = data[2:]
            self.query = data
            assert data[2:12] == b"\x01\x00\x00\x01" + b"\x00" * 6
            assert data[-4:] == b"\x00\x01\x00\x01"
            self.reply = setup["respond"](self)
            if self.kind == socket.SOCK_STREAM:
                self.reply = len(self.reply).to_bytes(2) + self.reply

        def recv(self, count):
            assert self.timeouts
            self.read_timeouts.append(self.timeouts[-1])
            if setup["read"]:
                return setup["read"](self, count)
            if self.kind == socket.SOCK_STREAM:
                count = min(count, 3)
            data, self.reply = self.reply[:count], self.reply[count:]
            return data

    setup = {"respond": unexpected, "read": None, "bind_error": False}
    monkeypatch.setattr(socket, "socket", Socket)
    yield setup, attempts
    assert all(attempt.closed for attempt in attempts)


def _failure(host=_HOST, servers=_SERVERS, timeout=10.0):
    with pytest.raises(ActionFailed) as failure:
        vpn_dns.resolve((host,), servers, _DEVICE, timeout=timeout)
    (problem,) = failure.value.problems
    assert problem.code == "host-unresolved"
    assert repr(host) in problem.message
    return problem.message


def test_keeps_original_keys_and_only_linked_answers(dns, monkeypatch):
    setup, attempts = dns
    ids = iter((1234, 5678))
    monkeypatch.setattr(vpn_dns.secrets, "randbits", lambda bits: next(ids))

    def respond(sock):
        query = sock.query
        if query[12:-4] == _wire("mixed.zone"):
            # Compress both the alias suffix and the owner of its address records.
            cname_data = len(query) + 12
            alias_owner = (0xC000 | cname_data).to_bytes(2)
            return _reply(
                query,
                [
                    _rr(5, b"\x06second\xc0\x12"),
                    _a("127.0.0.1", _wire("unrelated.example")),
                    _a("10.9.8.7", alias_owner),
                    _a("192.0.2.1", alias_owner),
                    _a("10.9.8.7", alias_owner),
                    _rr(
                        1,
                        IPv4Address("203.0.113.3").packed,
                        alias_owner,
                        record_class=3,
                    ),
                ],
                question=query[12:].upper(),
                extra=(_a("203.0.113.5", alias_owner),),
            )
        assert query[12:-4] == _wire(_HOST)
        return _reply(query, [_a("203.0.113.7")])

    setup["respond"] = respond
    result = vpn_dns.resolve(("MiXeD.Zone.", _HOST, _HOST), _SERVERS, _DEVICE)
    assert list(result.items()) == [
        ("MiXeD.Zone.", ("10.9.8.7", "192.0.2.1")),
        (_HOST, ("203.0.113.7",)),
    ]
    assert [int.from_bytes(sock.query[:2]) for sock in attempts] == [1234, 5678]
    assert all(sock.kind == socket.SOCK_DGRAM for sock in attempts)


def test_retries_truncated_response_over_tcp_and_follows_alias(dns):
    setup, attempts = dns

    def respond(sock):
        if sock.query[12:-4] == _wire("changed.example"):
            return _reply(sock.query, [_a("172.20.1.2")])
        if sock.kind == socket.SOCK_DGRAM:
            # A valid truncation can leave part of a record after the complete question.
            return _reply(sock.query, [b"\xc0"], flags=0x8380)
        return _reply(sock.query, [_rr(5, _wire("changed.example"))])

    setup["respond"] = respond
    assert vpn_dns.resolve((_HOST,), _SERVERS, _DEVICE) == {_HOST: ("172.20.1.2",)}
    assert [sock.kind for sock in attempts] == [
        socket.SOCK_DGRAM,
        socket.SOCK_STREAM,
        socket.SOCK_DGRAM,
    ]
    assert attempts[0].query == attempts[1].query
    assert all(sock.server == _SERVERS[0] for sock in attempts)


@pytest.mark.parametrize(
    "address",
    (
        "0.0.0.0",
        "0.1.2.3",
        "127.9.8.7",
        "169.254.1.2",
        "224.1.2.3",
        "240.0.0.1",
        "255.255.255.255",
    ),
)
def test_rejects_entire_address_set_with_an_unsafe_address(dns, address):
    setup, attempts = dns
    setup["respond"] = lambda sock: _reply(sock.query, [_a("10.1.2.3"), _a(address)])
    assert "unsafe IPv4" in _failure()
    assert [sock.server for sock in attempts] == list(_SERVERS)


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(lambda q: _reply(q, flags=0x8183), id="nxdomain"),
        pytest.param(lambda q: _reply(q), id="no-data"),
        pytest.param(
            lambda q: _reply(q, extra=(_a("10.0.0.1"),)), id="additional-only"
        ),
        pytest.param(
            lambda q: _reply(q, [_a("10.0.0.1", _wire("other.example"))]),
            id="unrelated-only",
        ),
        pytest.param(lambda q: _reply(q, [_rr(1, b"\x01")]), id="short-address"),
        pytest.param(
            lambda q: _reply(q, [_a("10.0.0.1")], answer_count=2), id="bad-record-count"
        ),
        pytest.param(lambda q: _reply(q, [_a("10.0.0.1")]) + b"\0", id="trailing-data"),
        pytest.param(
            lambda q: _reply(q, [_rr(5, _wire("other.example") + b"X")]),
            id="oversized-cname",
        ),
        pytest.param(lambda q: _reply(q, [_rr(5, _OWNER)]), id="cname-loop"),
        pytest.param(
            lambda q: _reply(q, [_rr(5, _wire("other.example")), _a("10.0.0.1")]),
            id="alias-and-address",
        ),
        pytest.param(
            lambda q: _reply(
                q, [_rr(5, _wire("other.example")), _rr(5, _wire("third.example"))]
            ),
            id="conflicting-cnames",
        ),
        pytest.param(
            lambda q: _reply(q, [_rr(1, b"\0" * 4, b"\xff\xff")]),
            id="pointer-outside-packet",
        ),
        pytest.param(
            lambda q: _reply(q, [(0xC000 | len(q)).to_bytes(2) + b"\0" * 10]),
            id="pointer-to-itself",
        ),
        pytest.param(
            lambda q: _reply(q, [_a("10.0.0.1")], identifier=int.from_bytes(q[:2]) ^ 1),
            id="wrong-identifier",
        ),
        pytest.param(
            lambda q: _reply(q, [_a("10.0.0.1")], flags=0x0180),
            id="query-instead-of-response",
        ),
        pytest.param(
            lambda q: _reply(q, flags=0x8380, question=_wire("other.example") + q[-4:]),
            id="wrong-question-with-truncation",
        ),
        pytest.param(
            lambda q: _reply(q, [_a("10.0.0.1")], question=q[12:-2] + b"\x00\x03"),
            id="wrong-question-class",
        ),
    ],
)
def test_negative_and_malformed_replies(dns, reply):
    setup, attempts = dns
    setup["respond"] = lambda sock: reply(sock.query)
    _failure(servers=_SERVERS[:1])
    assert [sock.kind for sock in attempts] == [socket.SOCK_DGRAM]


def test_stops_long_alias_chains(dns):
    setup, attempts = dns
    names = iter(f"alias-{index}.example" for index in range(20))
    setup["respond"] = lambda sock: _reply(sock.query, [_rr(5, _wire(next(names)))])
    assert "alias chain" in _failure(servers=_SERVERS[:1])
    assert len(attempts) == 9


def test_retransmits_lost_udp_query_on_the_same_socket(dns, monkeypatch):
    setup, attempts = dns
    now = 0.0
    monkeypatch.setattr(vpn_dns.time, "monotonic", lambda: now)
    queries = []

    def respond(sock):
        queries.append(sock.query)
        return _reply(sock.query, [_a("10.0.0.1")])

    def read(sock, count):
        nonlocal now
        if len(queries) == 1:
            now += sock.timeouts[-1]
            raise TimeoutError
        return sock.reply[:count]

    setup.update(respond=respond, read=read)
    assert vpn_dns.resolve((_HOST,), _SERVERS[:1], _DEVICE, timeout=5.0) == {
        _HOST: ("10.0.0.1",)
    }
    (sock,) = attempts
    assert sock.kind == socket.SOCK_DGRAM
    assert queries == [sock.query, sock.query]
    assert sock.read_timeouts == [2.0, 3.0]


def test_slow_server_leaves_time_for_failover(dns, monkeypatch):
    setup, attempts = dns
    now = 50.0
    monkeypatch.setattr(vpn_dns.time, "monotonic", lambda: now)
    setup["respond"] = lambda sock: _reply(sock.query, [_a("10.0.0.1")])

    def read(sock, count):
        nonlocal now
        if sock.server == _SERVERS[0]:
            now += sock.timeouts[-1]
            raise TimeoutError
        now += 0.5
        return sock.reply[:count]

    setup["read"] = read
    assert vpn_dns.resolve((_HOST, "single-label"), _SERVERS, _DEVICE, timeout=4.0) == {
        _HOST: ("10.0.0.1",),
        "single-label": ("10.0.0.1",),
    }
    assert [sock.server for sock in attempts] == list(_SERVERS) * 2
    assert [sock.read_timeouts for sock in attempts] == [
        [0.5, 0.5],
        [0.5],
        [0.625, 0.625],
        [0.625],
    ]
    assert all(sock.query[12:-4] == _wire("single-label") for sock in attempts[2:])


@pytest.mark.parametrize("outcome", ["conflict", "timeout", "cleanup"])
def test_route_conflict_survives_failed_lookup_but_not_cleanup_error(dns, outcome):
    setup, attempts = dns

    @contextmanager
    def route(server):
        if server == _SERVERS[0] or outcome == "conflict":
            raise vpn_dns.RouteConflict(Problem("route-conflict", "Existing route"))
        try:
            yield
        finally:
            if outcome == "cleanup":
                raise ActionFailed(Problem("route-failed", "Cannot remove route"))

    def timeout(sock):
        raise TimeoutError

    setup["respond"] = timeout
    with pytest.raises(ActionFailed) as failure:
        vpn_dns.resolve((_HOST,), _SERVERS, _DEVICE, route=route)
    code = "route-failed" if outcome == "cleanup" else "route-conflict"
    assert failure.value.problems[0].code == code
    assert [sock.server for sock in attempts] == (
        [] if outcome == "conflict" else [_SERVERS[1]]
    )


def test_route_time_uses_the_existing_deadline(dns, monkeypatch):
    setup, attempts = dns
    now = 0.0
    monkeypatch.setattr(vpn_dns.time, "monotonic", lambda: now)
    setup["respond"] = lambda sock: _reply(sock.query, [_a("10.0.0.1")])

    @contextmanager
    def route(server):
        nonlocal now
        now += 0.25
        try:
            yield
        finally:
            now += 0.25

    def read(sock, count):
        nonlocal now
        if sock.server == _SERVERS[0]:
            now += sock.timeouts[-1]
            raise TimeoutError
        return sock.reply[:count]

    setup["read"] = read
    vpn_dns.resolve((_HOST,), _SERVERS, _DEVICE, timeout=4.0, route=route)
    assert [sock.read_timeouts for sock in attempts] == [[0.875, 0.875], [0.75]]


def test_slow_tcp_reads_share_the_deadline(dns, monkeypatch):
    setup, attempts = dns
    now = 50.0
    monkeypatch.setattr(vpn_dns.time, "monotonic", lambda: now)

    def respond(sock):
        if sock.kind == socket.SOCK_DGRAM:
            return _reply(sock.query, flags=0x8380)
        return _reply(sock.query, [_a("10.0.0.1")])

    def read(sock, count):
        nonlocal now
        if sock.kind == socket.SOCK_DGRAM:
            now += 0.5
            return sock.reply[:count]
        now += min(0.5, sock.timeouts[-1])
        chunk, sock.reply = sock.reply[:1], sock.reply[1:]
        return chunk

    setup.update(respond=respond, read=read)
    assert "timed out" in _failure(servers=_SERVERS[:1], timeout=2.0)
    assert now == 52.0
    assert attempts[1].timeouts[-3:] == [1.5, 1.0, 0.5]


def test_bind_failure_never_connects(dns):
    setup, attempts = dns
    setup["bind_error"] = True
    assert "cannot bind" in _failure()
    assert len(attempts) == 1
    assert attempts[0].server is None


def test_missing_binding_never_opens_a_socket(dns, monkeypatch):
    _, attempts = dns
    monkeypatch.delattr(socket, "SO_BINDTODEVICE")
    assert "cannot bind" in _failure()
    assert not attempts


@pytest.mark.parametrize(
    ("host", "servers", "reason"),
    [
        pytest.param(_HOST, (), "did not supply", id="no-servers"),
        pytest.param(_HOST, ("dns.example",), "invalid IPv4", id="server-hostname"),
        pytest.param(_HOST, ("127.0.0.53",), "unsafe IPv4", id="loopback-server"),
        pytest.param("bad..example", _SERVERS, "name is invalid", id="empty-label"),
    ],
)
def test_invalid_inputs_never_open_a_socket(dns, host, servers, reason):
    _, attempts = dns
    assert reason in _failure(host=host, servers=servers)
    assert not attempts
