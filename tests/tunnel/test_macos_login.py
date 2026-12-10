import io
import subprocess
import sys
from base64 import b64encode
from urllib.error import URLError
from urllib.parse import parse_qs

import pytest

from tunnelholder.errors import ActionFailed
from tunnelholder.tunnel import login, macos_login

pytestmark = pytest.mark.usefixtures("th_env")


def _reply(method, payload):
    encoded = b64encode(payload.encode("utf-8")).decode("ascii")
    return (
        "<prelogin-response><status>Success</status>"
        f"<saml-auth-method>{method}</saml-auth-method>"
        f"<saml-request>{encoded}</saml-request></prelogin-response>"
    ).encode("ascii")


@pytest.mark.parametrize(
    ("entry", "path", "client_os", "method", "expected"),
    [
        ("portal", "global-protect", "Linux", "POST", (None, "<form></form>")),
        (
            "gateway",
            "ssl-vpn",
            "Windows",
            "REDIRECT",
            ("https://login.example.edu/saml", None),
        ),
    ],
)
def test_prelogin_request(entry, path, client_os, method, expected):
    args = macos_login.parse_args(
        [f"--{entry}", "--clientos", client_os, "--no-cookies", "vpn.example.edu"]
    )

    def opener(request, *, timeout):
        assert request.full_url == f"https://vpn.example.edu/{path}/prelogin.esp"
        assert request.get_method() == "POST"
        assert request.get_header("User-agent") == "PAN GlobalProtect"
        assert request.get_header("Content-type") == "application/x-www-form-urlencoded"
        assert timeout == 30
        assert parse_qs(request.data.decode("ascii")) == {
            "tmp": ["tmp"],
            "kerberos-support": ["yes"],
            "ipv6-support": ["yes"],
            "clientVer": ["4100"],
            "clientos": [client_os],
        }
        return io.BytesIO(_reply(method, expected[0] or expected[1]))

    assert macos_login.prelogin(args, opener=opener) == expected


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            b"<prelogin-response><status>Error</status></prelogin-response>",
            "prelogin failed",
        ),
        (
            b"<prelogin-response><status>Success</status></prelogin-response>",
            "no SAML request",
        ),
        (b"not XML", "invalid XML"),
        (b"<html/>", "Expected a GlobalProtect prelogin response"),
        (_reply("OTHER", "payload"), "unknown SAML method"),
        (
            _reply("POST", "payload").replace(b"cGF5bG9hZA==", b"%%%"),
            "invalid SAML request",
        ),
    ],
)
def test_bad_prelogin_response(data, message):
    args = macos_login.parse_args(["vpn.example.edu"])
    with pytest.raises(ActionFailed, match=message):
        macos_login.prelogin(args, opener=lambda request, timeout: io.BytesIO(data))


def test_prelogin_tls_error():
    args = macos_login.parse_args(["vpn.example.edu"])

    def opener(request, timeout):
        raise URLError(macos_login.ssl.SSLError("TLS negotiation failed"))

    with pytest.raises(ActionFailed, match="legacy_tls"):
        macos_login.prelogin(args, opener=opener)


def test_saml_tags_in_html_comments():
    html = """
        <saml-username>outside</saml-username>
        <!-- <saml-username>alice</saml-username><saml-status>ok</saml-status> -->
        <!-- <saml-username>broken</saml-username><not-closed> -->
        <!-- <saml-username/> -->
        <!-- <prelogin-cookie>one&amp;two</prelogin-cookie><ignored>value</ignored> -->
        <!-- <portal-userauthcookie>token==</portal-userauthcookie> -->
        <!-- <saml-username>unfinished
    """
    assert macos_login.saml_tags_in_html(html) == {
        "saml-username": "alice",
        "saml-status": "ok",
        "prelogin-cookie": "one&two",
        "portal-userauthcookie": "token==",
    }


@pytest.mark.parametrize(
    ("entry", "client_os", "system", "cookie_field", "server", "user", "cookie"),
    [
        ("portal", "Linux", "linux-64", "prelogin-cookie", None, "alice", "token=="),
        (
            "gateway",
            "Windows",
            "win",
            "portal-userauthcookie",
            "gateway.example.edu:443",
            "Alice Example",
            "tökén",
        ),
        ("portal", "Mac", "mac-intel", "prelogin-cookie", None, "alíce", "a b"),
    ],
)
def test_result_lines_parse(
    entry, client_os, system, cookie_field, server, user, cookie
):
    args = macos_login.parse_args(
        [f"--{entry}", "--clientos", client_os, "vpn.example.edu"]
    )
    fields = {"saml-username": user, cookie_field: cookie}
    if server:
        fields["server"] = server
    definition = {"kind": "globalprotect"}
    output = macos_login.result_lines(args, fields)
    result = login.parse(output, definition)

    assert login.openconnect_args(result, definition) == (
        [
            "--passwd-on-stdin",
            "--protocol=gp",
            "--user",
            user,
            "--os",
            system,
            "--usergroup",
            f"{entry}:{cookie_field}",
        ],
        f"https://{server or args.server}",
        cookie,
    )


@pytest.mark.parametrize("character", ["'", "\r", "\n", "\0"])
def test_refuses_invalid_result(character, monkeypatch, capsys):
    monkeypatch.setattr(macos_login, "prelogin", lambda args: (None, "<form></form>"))
    monkeypatch.setattr(
        macos_login,
        "run_login",
        lambda args, url, html: {
            "saml-username": "alice",
            "prelogin-cookie": f"secret{character}value",
        },
    )

    assert macos_login.main(["vpn.example.edu"]) == 1
    stdout, stderr = capsys.readouterr()
    assert stdout == ""
    assert "COOKIE" in stderr
    assert "secret" not in stderr


def test_module_without_macos_extra(th_env):
    env, _ = th_env
    response = _reply("POST", "<form></form>")
    script = f"""
import io
import runpy
import sys
import urllib.request

for name in ('objc', 'AppKit', 'Foundation', 'WebKit'):
    sys.modules[name] = None

urllib.request.urlopen = lambda request, timeout: io.BytesIO({response!r})
runpy.run_module('tunnelholder.tunnel.macos_login', run_name='__main__', alter_sys=True)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, "--no-cookies", "--portal", "vpn.example.edu"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert completed.returncode == 1
    assert completed.stdout == ""
    assert completed.stderr == "Install tunnelholder[macos] to open the login window.\n"
