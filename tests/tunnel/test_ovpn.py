import base64
from pathlib import Path

import pytest

from tunnelholder.errors import ActionFailed, ConfigError
from tunnelholder.tunnel import ovpn

FIXTURES = Path(__file__).parents[1] / "data" / "ovpn"
REMOTE = "remote vpn.example.test\n"
RAW_LIMIT = 960 * 1024


def read(tmp_path, source):
    path = tmp_path / "client.ovpn"
    path.write_bytes(source.encode("utf-8") if isinstance(source, str) else source)
    return ovpn.read_profile(path)


@pytest.mark.parametrize(
    ("fixture", "remotes", "credentials", "challenge"),
    [
        ("nordvpn", [(f"192.0.2.{i}", 1194, "udp") for i in range(11, 15)], True, None),
        ("surfshark", [("vpn.example.test", 1443, "tcp")], True, None),
        ("private-internet-access", [("vpn.example.test", 1198, "udp")], True, None),
        ("expressvpn", [("vpn.example.test", 1195, "udp")], True, None),
        (
            "proton-vpn",
            [(f"198.51.100.{i}", 1194, "udp") for i in range(1, 11)],
            True,
            None,
        ),
        ("access-server", [("vpn.example.test", 1194, "udp")], True, None),
        ("pfsense", [("vpn.example.test", 1194, "udp")], False, None),
        (
            "opnsense",
            [("vpn.example.test", 443, "tcp")],
            True,
            ("Enter OTP token:", True, "scrv1"),
        ),
    ],
)
def test_profiles(fixture, remotes, credentials, challenge):
    source = FIXTURES / f"{fixture}.ovpn"
    result = ovpn.read_profile(source)
    assert (result.remotes, result.credentials, result.challenge) == (
        tuple(remotes),
        credentials,
        challenge,
    )
    assert "auth-user-pass" not in result.text
    assert "static-challenge" not in result.text
    if fixture == "expressvpn":
        assert not any(
            line.startswith(("keysize ", "route-delay ", "route-method "))
            for line in result.text.splitlines()
        )
    if fixture == "pfsense":
        assert "<tls-auth>\nPLACEHOLDER TLS AUTH KEY\n</tls-auth>\n" in result.text
        assert "key-direction 1\n" in result.text
        assert "pfsense.key" not in result.text
    assert ovpn.parse_cleaned(result.text, "feed") == ovpn.Profile(
        result.text, result.remotes, False, None
    )


@pytest.mark.parametrize(
    "directive",
    """
    client
    tls-client
    pull
    remote backup.example.test 1234 tcp4-client
    proto udp4
    port 443
    remote-random
    resolv-retry infinite
    nobind
    lport 0
    persist-key
    persist-tun
    explicit-exit-notify 2
    connect-retry-max 2
    peer-fingerprint 00:00
    key-direction 1
    remote-cert-tls server
    remote-cert-ku a0 88
    remote-cert-eku "TLS Web Server Authentication"
    ns-cert-type server
    verify-x509-name "VPN server" subject
    tls-version-min 1.2 or-highest
    tls-version-max 1.3
    tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
    tls-ciphersuites TLS_AES_256_GCM_SHA384
    tls-groups X25519
    tls-cert-profile preferred
    ecdh-curve prime256v1
    cipher AES-256-CBC
    data-ciphers AES-256-GCM
    data-ciphers-fallback AES-256-CBC
    ncp-ciphers AES-256-GCM
    auth SHA256
    replay-window 64 15
    reneg-sec 100
    reneg-bytes 1000
    reneg-pkts 100
    ping 15
    ping-restart 90
    ping-exit 90
    ping-timer-rem
    keepalive 10 60
    inactive 100 1000
    hand-window 40
    tran-window 200
    tls-timeout 3
    tls-exit
    tun-mtu 1500
    tun-mtu-extra 32
    mssfix 1450
    fragment 1300
    sndbuf 0
    rcvbuf 0
    fast-io
    passtos
    tcp-nodelay
    comp-lzo no
    compress
    comp-noadapt
    allow-compression no
    disable-occ
    push-peer-info
    verb 3
    mute 10
    mute-replay-warnings
    auth-nocache
    """.strip().splitlines(),
)
def test_kept_directive(tmp_path, directive):
    directive = directive.strip()
    parsed = read(tmp_path, REMOTE + directive + "\n")
    assert parsed.text == REMOTE + directive + "\n"
    assert ovpn.parse_cleaned(parsed.text, "feed") == parsed


@pytest.mark.parametrize(
    "name",
    """
    ca cert key pkcs12 extra-certs tls-auth tls-crypt tls-crypt-v2 crl-verify
    peer-fingerprint
    """.split(),
)
def test_kept_blocks(tmp_path, name):
    block = f"<{name}>\n  placeholder data \t\n\n</{name}>\n"
    parsed = read(tmp_path, block + REMOTE)
    assert parsed.text == REMOTE + block
    assert ovpn.parse_cleaned(parsed.text, "feed") == parsed


@pytest.mark.parametrize(
    "directive",
    """
    dev tun0
    dev utun
    dev-type tun
    auth-user-pass
    static-challenge "Code?" 0 concat
    float
    script-security 0
    script-security 1
    auth-retry interact
    server-poll-timeout 10
    connect-timeout 10
    connect-retry 1
    route-nopull
    route-noexec
    ifconfig-noexec
    ifconfig-nowarn
    disable-dco
    route-delay 1
    route-method exe
    remote-random-hostname
    ignore-unknown-option unused
    ip-win32 dynamic
    block-outside-dns
    register-dns
    dhcp-renew
    dhcp-release
    tap-sleep 1
    win-sys env
    keysize 256
    ncp-disable
    no-iv
    key-method 2
    compat-names
    no-name-remapping
    prng SHA256 16
    max-routes 42
    tun-ipv6
    opt-verify
    dh example.pem
    setenv CLIENT_CERT 0
    setenv PUSH_PEER_INFO
    setenv FORWARD_COMPATIBLE 1
    setenv SERVER_POLL_TIMEOUT 15
    setenv opt block-outside-dns
    setenv opt unknown-option
    """.strip().splitlines(),
)
def test_dropped_directive(tmp_path, directive):
    source = REMOTE + directive.strip() + "\n"
    assert read(tmp_path, source).text == REMOTE
    with pytest.raises(ActionFailed, match="OpenVPN file feed, line 2:") as failure:
        ovpn.parse_cleaned(source, "feed")
    assert failure.value.problems[0].code == "openvpn-config"


REFUSED_GROUPS = [
    (
        "sets up the tunnel's address and routes",
        """
        up down down-pre route-up route-pre-down ipchange tls-verify
        auth-user-pass-verify learn-address client-connect client-disconnect
        dns-updown iproute plugin up-restart up-delay engine providers
        """.split()
        + ["script-security 2", "script-security 3", "setenv opt up /bin/x"],
    ),
    (
        "runs OpenVPN with its own log and state",
        """
        config cd chroot askpass capath tmp-dir log log-append status writepid
        tls-export-cert management management-client management-query-passwords
        daemon syslog user group mlock nice mark bind-dev dev-node genkey mktun rmtun
        """.split()
        + ["crl-verify revoked.txt dir"],
    ),
    (
        "list the hosts to reach as destinations or extra_hosts",
        """
        redirect-gateway redirect-private route route-ipv6 route-gateway route-metric
        ifconfig ifconfig-ipv6 topology dhcp-option dns block-ipv6 lladdr txqueuelen
        """.split()
        + ["pull-filter accept redirect-gateway"],
    ),
    (
        "Replace the whole line or block with just auth-user-pass",
        ["auth-user-pass login.txt", "<auth-user-pass>"],
    ),
    ("profile that does not require an HTTP proxy", ["http-proxy-user-pass"]),
    (
        "does not support this",
        [
            "dev tap0",
            "dev-type tap",
            "http-proxy",
            "http-proxy-option",
            "socks-proxy",
            "socks-proxy-extra",
            "<connection>",
            "pkcs11-id",
            "cryptoapicert",
            "secret",
            "no-replay",
            "local",
            "bind",
            "rport",
            "lport 1194",
            "setenv LD_PRELOAD x",
            "setenv opt setenv LD_PRELOAD x",
            "setenv opt http-proxy",
        ],
    ),
    ("Replace it with verify-x509-name", ["tls-remote vpn.example.test"]),
    ("report it with the provider's name", ["unknown", "setenv-safe LD_PRELOAD x"]),
]


@pytest.mark.parametrize(
    ("option", "fix"),
    [(option, fix) for fix, group in REFUSED_GROUPS for option in group],
)
def test_refused_directive(tmp_path, option, fix):
    source = REMOTE + option + "\n"
    if option.startswith("setenv opt "):
        directive = option.split()[2]
    else:
        directive = option.split()[0]
    with pytest.raises(ConfigError, match=r"client\.ovpn, line 2:") as failure:
        read(tmp_path, source)
    problem = failure.value.problems[0]
    assert problem.code == "openvpn-config"
    if directive in {"unknown", "setenv-safe", "socks-proxy-extra"}:
        assert repr(directive) not in problem.message
    else:
        assert repr(directive) in problem.message
    assert fix in problem.fix
    with pytest.raises(ActionFailed) as failure:
        ovpn.parse_cleaned(source, "feed")
    assert failure.value.problems[0].code == "openvpn-config"


@pytest.mark.parametrize(
    "template", ["{}", "<{}>", '{} "bad', "{}" * 6, "management-{}"]
)
def test_misplaced_key_line_is_private(tmp_path, template):
    secret = base64.b64encode(b"base64-encoded-key-material").decode("ascii") * 2
    line = template.replace("{}", secret)
    with pytest.raises(ConfigError, match=r"client\.ovpn, line 5:") as error:
        read(tmp_path, REMOTE + "<key>\ntext\n</key>\n" + line + "\n")
    assert secret[:16] not in str(error.value)
    assert error.value.problems[0].fix


def test_optional_kept_options_verbosity_and_challenge(tmp_path):
    source = (
        REMOTE
        + "setenv opt tls-version-min 1.2 or-highest\n"
        + "verb 7\nsetenv opt auth-user-pass\n"
        + 'static-challenge "Security code?" 0 concat\n'
    )
    profile = read(tmp_path, source)
    assert profile.text == REMOTE + "tls-version-min 1.2 or-highest\nverb 4\n"
    assert profile.credentials
    assert profile.challenge == ("Security code?", False, "concat")
    assert ovpn.parse_cleaned(profile.text, "feed") == ovpn.Profile(
        profile.text, profile.remotes, False, None
    )


def test_quoting_comments_bom_and_crlf(tmp_path):
    directive = r"""verify-x509-name "two words \" ' \\ # ;" name"""
    source = (
        "\ufeff# comment\n ; comment\n\t--"
        + directive
        + " ; comment\nremote vpn.example.test # comment\n"
        + r"""verify-x509-name vpn\ server name"""
        + "\nverify-x509-name 'a"
        + "\\"
        + "b' subject\n"
        + "  <ca> \n  data\t \n\t</ca> \n"
    )
    profile = read(tmp_path, source.replace("\n", "\r\n"))
    assert profile.text == (
        directive
        + "\n"
        + REMOTE
        + 'verify-x509-name "vpn server" name\n'
        + r"""verify-x509-name "a\\b" subject"""
        + "\n<ca>\n  data\t \n</ca>\n"
    )
    assert ovpn.parse_cleaned(profile.text, tmp_path / "fed.ovpn") == profile


@pytest.mark.parametrize(
    ("source", "line", "reason"),
    [
        ("#x" + "x" * 253 + "\n", 2, "256 bytes"),
        ("#é" + "é" * 127 + "\n", 2, "256 bytes"),
        ("verify-x509-name 'a" + "\\" * 128 + "'\n", 2, "would produce a line"),
        ("ca foo\0bar\n", 2, "NUL"),
        (b"ca \xff\n", 2, "not UTF-8"),
        ('verify-x509-name "oops\n', 2, "unterminated quote"),
        ("verify-x509-name 'oops\n", 2, "unterminated quote"),
        (r'verify-x509-name "invalid\q"' + "\n", 2, "invalid backslash"),
        ("<ca>\nPLACEHOLDER\n", 2, "no closing tag"),
        ("<ca>\n \t<cert>\n</ca>\n", 3, "nested"),
        ("<ca>\n  </ca> trailing\n</ca>\n", 3, "malformed inline tag"),
        ("<ca>\n\f<arbitrary\n</ca>\n", 3, "nested"),
        ("<ca>\ncontent\r\r\n</ca>\n", 3, "stray carriage return"),
    ],
)
def test_malformed_profile(tmp_path, source, line, reason):
    prefix = REMOTE.encode() if isinstance(source, bytes) else REMOTE
    with pytest.raises(ConfigError, match=rf"client\.ovpn, line {line}:.*{reason}"):
        read(tmp_path, prefix + source)


def test_maximum_line_is_255_bytes_including_line_end(tmp_path):
    line = "verify-x509-name " + "a" * 237
    assert len((line + "\n").encode()) == 255
    parsed = read(tmp_path, REMOTE + line + "\n")
    assert parsed.text == REMOTE + line + "\n"
    assert ovpn.parse_cleaned(parsed.text, "feed") == parsed
    with pytest.raises(ConfigError, match="256 bytes"):
        read(tmp_path, REMOTE + line + "X\n")


def test_referenced_files(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "my ca.crt").write_bytes(b"  placeholder CA  \r\n")
    (keys / "ta.key").write_text("placeholder TLS key", encoding="utf-8")
    p12 = bytes(range(140))
    (keys / "client.p12").write_bytes(p12)
    profile = read(
        tmp_path,
        'ca "keys/my ca.crt"\n'
        "tls-auth keys/ta.key 1\n"
        "pkcs12 keys/client.p12\n" + REMOTE,
    )
    assert profile.text.startswith(
        "key-direction 1\n"
        + REMOTE
        + "<ca>\n  placeholder CA  \n</ca>\n"
        + "<tls-auth>\nplaceholder TLS key\n</tls-auth>\n"
        + "<pkcs12>\n"
    )
    encoded = profile.text.split("<pkcs12>\n")[1].split("</pkcs12>")[0].splitlines()
    assert all(len(line) == 64 for line in encoded[:-1])
    assert 0 < len(encoded[-1]) <= 64
    assert base64.b64decode("".join(encoded), validate=True) == p12
    assert ovpn.parse_cleaned(profile.text, "feed") == profile

    # The base64 text fits until the line endings are added.
    (keys / "client.p12").write_bytes(bytes(380 * 1024))
    with pytest.raises(ConfigError, match=r"client\.ovpn, line 2: 'pkcs12'.*512 KiB"):
        read(tmp_path, REMOTE + "pkcs12 keys/client.p12\n")


def test_inline_references_and_key_direction_order(tmp_path):
    profile = read(
        tmp_path,
        REMOTE + "ca [inline]\ntls-auth [inline] 1\nkey-direction 0\n"
        "<ca>\nplaceholder CA\n</ca>\n"
        "<tls-auth>\nplaceholder TLS key\n</tls-auth>\n",
    )
    assert profile.text == (
        REMOTE + "key-direction 1\nkey-direction 0\n"
        "<ca>\nplaceholder CA\n</ca>\n"
        "<tls-auth>\nplaceholder TLS key\n</tls-auth>\n"
    )
    assert ovpn.parse_cleaned(profile.text, "feed") == profile


@pytest.mark.parametrize(
    ("directive", "contents", "error"),
    [
        ("ca missing.pem", None, "could not read"),
        ("ca [inline]", None, "no matching inline block"),
        ("ca data", b"\xff", "not UTF-8"),
        ("ca data", b"\0", "NUL"),
        ("ca data", b" \t</ca>\n", "nested or malformed inline tag"),
        ("ca data", b"x" * 255, "256 bytes"),
        ("ca data", b"x\r", "stray carriage return"),
    ],
)
def test_bad_reference(tmp_path, directive, contents, error):
    if contents is not None:
        (tmp_path / "data").write_bytes(contents)
    with pytest.raises(ConfigError, match=rf"client\.ovpn, line 2: 'ca'.*{error}"):
        read(tmp_path, REMOTE + directive + "\n")


def test_crl_limit_counts_emitted_body_in_both_parses(tmp_path):
    crl = (
        "-----BEGIN X509 CRL-----\n"
        + ("A" * 64 + "\n") * 8065
        + "AAAAAAAAAAAA\n-----END X509 CRL-----\n\n"
    )
    assert len(crl.encode()) == 524287
    source = REMOTE + "crl-verify revoked.pem\n"
    path = tmp_path / "revoked.pem"
    path.write_bytes(crl.replace("\n", "\r\n").encode())
    profile = read(tmp_path, source)
    assert profile.text == REMOTE + f"<crl-verify>\n{crl}</crl-verify>\n"
    assert ovpn.parse_cleaned(profile.text, "feed") == profile

    oversized = REMOTE + f"<crl-verify>\n{crl}\n</crl-verify>\n"
    reason = "line 2: 'crl-verify'.*512 KiB"
    with pytest.raises(ConfigError, match=rf"client\.ovpn, {reason}"):
        read(tmp_path, oversized)
    with pytest.raises(ActionFailed, match=f"feed, {reason}"):
        ovpn.parse_cleaned(oversized, "feed")

    # A referenced file without a final newline gains one when inlined.
    path.write_bytes(("\n\n" + crl.rstrip("\n")).encode())
    with pytest.raises(ConfigError, match=rf"client\.ovpn, {reason}"):
        read(tmp_path, source)


def test_raw_inputs_aggregate_limit_and_expanded_round_trip(tmp_path):
    source = REMOTE + "ca user.pem\ncrl-verify revoked.pem\npkcs12 user.p12\n"
    body = (b"A" * 64 + b"\n") * 7000
    (tmp_path / "user.pem").write_bytes(body)
    (tmp_path / "revoked.pem").write_bytes(body)
    size = RAW_LIMIT - len(source.encode()) - 2 * len(body)
    binary = tmp_path / "user.p12"
    binary.write_bytes(bytes(size))
    profile = read(tmp_path, source)
    assert len(profile.text.encode()) > RAW_LIMIT
    assert ovpn.parse_cleaned(profile.text, "feed") == profile
    binary.write_bytes(bytes(size + 1))
    with pytest.raises(ConfigError, match=r"line 4: 'pkcs12'.*960 KiB"):
        read(tmp_path, source)
    with pytest.raises(ConfigError, match=r"client\.ovpn:.*960 KiB"):
        read(tmp_path, bytes(RAW_LIMIT + 1))


@pytest.mark.parametrize(
    ("protocol", "name"),
    [
        ("udp", "udp"),
        ("udp4", "udp"),
        ("tcp", "tcp"),
        ("tcp4", "tcp"),
        ("tcp-client", "tcp"),
        ("tcp4-client", "tcp"),
    ],
)
def test_protocols(tmp_path, protocol, name):
    profile = read(
        tmp_path,
        REMOTE
        + f"remote 192.0.2.1 443 {protocol}\n"
        + "port 3456\n"
        + f"proto {protocol}\nremote backup.example.test 1194 udp\n",
    )
    assert profile.remotes == (
        ("vpn.example.test", 3456, name),
        ("192.0.2.1", 443, name),
        ("backup.example.test", 1194, "udp"),
    )


def test_remote_maximum_label_with_final_dot(tmp_path):
    host = "a" * 63 + ".vpn."
    profile = read(tmp_path, f"remote {host}\n")
    assert profile.remotes == ((host, 1194, "udp"),)


def test_remote_default_and_maximum(tmp_path):
    profile = read(tmp_path, REMOTE * 32)
    assert profile.remotes == (("vpn.example.test", 1194, "udp"),) * 32


@pytest.mark.parametrize(
    ("source", "name"),
    [
        ("client\n", "remote"),
        (REMOTE * 33, "remote"),
        ("remote ::1\n", "remote"),
        ("remote [::1]\n", "remote"),
        ("remote invalid/host\n", "remote"),
        ("remote edge..vpn\n" + REMOTE, "remote"),
        ("remote " + "a" * 64 + ".vpn\n" + REMOTE, "remote"),
        ("remote 192.168.0.256\n", "remote"),
        ("remote vpn.example.test 0\n", "remote"),
        ("remote vpn.example.test 65536\n", "remote"),
        ("remote vpn.example.test 1194 udp6\n", "remote"),
        ("remote vpn.example.test 1194 tcp4-server\n", "remote"),
        (REMOTE + "proto tcp6-client\n", "proto"),
        (REMOTE + "proto tcp-server\n", "proto"),
    ],
)
def test_bad_remotes(tmp_path, source, name):
    with pytest.raises(ConfigError, match=repr(name)):
        read(tmp_path, source)


@pytest.mark.parametrize(
    "source",
    [
        "ca local.pem",
        "tls-auth [inline] 1",
        "<auth-user-pass>\nalice\nsecret\n</auth-user-pass>",
        "dev tun",
        "script-security 1",
        "setenv opt tls-version-min 1.2",
        "--up /bin/x",
        '"--plugin" example.so',
        "<ca>\n\v</ca> trailing\n",
    ],
)
def test_holder_rejects_non_cleaned_forms(source):
    with pytest.raises(
        ActionFailed, match="OpenVPN file fed profile, line [23]:"
    ) as err:
        ovpn.parse_cleaned(REMOTE + source + "\n", "fed profile")
    assert err.value.exit_code == 1
    assert err.value.problems[0].code == "openvpn-config"


def test_build_input():
    assert ovpn.build_input(REMOTE, None, None) == REMOTE
    assert ovpn.build_input(REMOTE, "alice", "secret") == (
        REMOTE + "<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n"
    )
    limit_password = "é" * 63 + "x"
    assert ovpn.CREDENTIAL_LIMIT == 127
    assert ovpn.build_input(REMOTE.rstrip("\n"), "alice", limit_password) == (
        REMOTE + f"<auth-user-pass>\nalice\n{limit_password}\n</auth-user-pass>\n"
    )


@pytest.mark.parametrize("field", ["username", "password"])
@pytest.mark.parametrize(
    "bad",
    [
        None,
        "",
        "secret\nnext",
        "secret\rnext",
        "secret\0",
        "\t </auth-user-pass> anything",
        "\v</auth-user-pass>",
        "é" * 64,
        "x" * 128,
        "secret\u2028line",
        "\ud800",
    ],
)
def test_credential_refusals(field, bad):
    args = {"username": "alice", "password": "valid"}
    args[field] = bad
    with pytest.raises(ActionFailed, match=rf"OpenVPN {field}") as failure:
        ovpn.build_input(REMOTE, **args)
    assert failure.value.problems[0].code == "openvpn-config"
    if bad:
        assert bad not in str(failure.value)


def test_compose_password():
    assert (
        ovpn.compose_password("secret", "123456", "scrv1") == "SCRV1:c2VjcmV0:MTIzNDU2"
    )
    assert ovpn.compose_password("secret", "123456", "concat") == "secret123456"
    assert ovpn.compose_password("é", "雪", "scrv1") == "SCRV1:w6k=:6Zuq"


def test_rewrite_remotes_preserves_tcp_without_client_and_inline_data(tmp_path):
    block = "<ca>\nremote looks-like-a-directive.test\nverb 8\n</ca>\n"
    source = (
        "tls-client\npull\nproto tcp-client\n"
        + REMOTE
        + "verb 1\nverb 7\nremote other.example.test 443 tcp-client\n"
        + "verb 3\n"
        + block
    )
    endpoints = [("192.0.2.1", 443, "tcp"), ("192.0.2.2", 1194, "udp")]
    profile = read(tmp_path, source)
    assert profile.remotes == (
        ("vpn.example.test", 1194, "tcp"),
        ("other.example.test", 443, "tcp"),
    )
    assert "remote other.example.test 443 tcp-client\n" in profile.text
    fed = ovpn.parse_cleaned(profile.text, "feed")
    assert fed == profile
    expected = (
        "tls-client\npull\nproto tcp-client\n"
        "remote 192.0.2.1 443 tcp-client\nremote 192.0.2.2 1194 udp\n"
        "verb 1\nverb 4\nverb 3\n" + block
    )
    assert ovpn.rewrite_remotes(fed.text, endpoints) == expected
    assert ovpn.rewrite_remotes(fed.text, endpoints, client_credentials=True) == (
        expected.replace("verb 4\nverb 3\n", "verb 2\nverb 2\n")
    )


def test_rewrite_without_verb_in_client_credentials_mode():
    assert (
        ovpn.rewrite_remotes(
            REMOTE, [("192.0.2.1", 443, "tcp")], client_credentials=True
        )
        == "remote 192.0.2.1 443 tcp-client\n"
    )


def test_rewrite_rejects_an_invalid_endpoint():
    with pytest.raises(ActionFailed, match="Invalid OpenVPN remote endpoint"):
        ovpn.rewrite_remotes(REMOTE, [("vpn.example.test\nup /bin/x", 443, "tcp")])
