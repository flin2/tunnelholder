import os
import stat
import sys
from contextlib import ExitStack
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
from zipfile import Path as ZipPath
from zipfile import ZipFile

import pytest

from tunnelholder import paths
from tunnelholder.errors import ActionFailed
from tunnelholder.run import run
from tunnelholder.tunnel import login

ANYCONNECT = {"kind": "anyconnect", "server": "https://vpn.example.edu/saml"}
GLOBALPROTECT = {
    "name": "campus",
    "kind": "globalprotect",
    "server": "vpn.example.edu",
    "user": None,
    "interface": "th-campus",
    "client_version": None,
    "entry": "portal",
    "client_os": "linux",
    "legacy_tls": False,
    "device": None,
    "udp_port": None,
    "hosts": ["lab.example.edu"],
    "probes": [["lab.example.edu", 22]],
}
ANYCONNECT_RESULT = b"HOST=vpn.example.edu\nCOOKIE=token==\nFINGERPRINT=pin-sha256:pin="


def gp_result(host="https://vpn.example.edu/portal:group"):
    return f"HOST={host}\nUSER=alice\nCOOKIE=token==\nOS=linux"


@pytest.mark.parametrize(
    ("definition", "program", "expected_args", "reply"),
    [
        (
            ANYCONNECT,
            "openconnect-sso",
            ["-s", ANYCONNECT["server"], "-l", "WARNING", "--authenticate", "shell"],
            ANYCONNECT_RESULT.decode(),
        ),
        (
            GLOBALPROTECT,
            "gp-saml-gui",
            [
                "--no-cookies",
                "--portal",
                "--clientos",
                "Linux",
                GLOBALPROTECT["server"],
            ],
            gp_result(),
        ),
        (
            {
                **GLOBALPROTECT,
                "entry": "gateway",
                "client_os": "windows",
                "legacy_tls": True,
            },
            "gp-saml-gui",
            [
                "--no-cookies",
                "--gateway",
                "--clientos",
                "Windows",
                GLOBALPROTECT["server"],
            ],
            gp_result("https://vpn.example.edu/gateway:group"),
        ),
        (
            {
                **GLOBALPROTECT,
                "entry": "portal",
                "client_os": "mac",
                "legacy_tls": False,
            },
            "gp-saml-gui",
            ["--no-cookies", "--portal", "--clientos", "Mac", GLOBALPROTECT["server"]],
            gp_result(),
        ),
    ],
)
def test_linux_helper(
    definition, program, expected_args, reply, th_env, state, calls, monkeypatch
):
    env, home = th_env
    env = {
        **env,
        "OPENSSL_CONF": "parent.cnf",
        "QT_XCB_GL_INTEGRATION": "none",
        "PYTHONIOENCODING": "latin-1",
    }
    monkeypatch.setattr(login, "sys", SimpleNamespace(platform="linux"))
    state.update(lambda data: data["replies"].update({program: {"stdout": reply}}))

    argv, child_env = login.helper_command(definition, env=env)
    assert argv[0] == str(home / "bin" / program)
    assert child_env["PATH"] == os.pathsep.join((str(home / ".local/bin"), env["PATH"]))
    assert child_env["QT_XCB_GL_INTEGRATION"] == "xcb_glx"
    assert child_env["PYTHONIOENCODING"] == "utf-8"
    assert env["OPENSSL_CONF"] == "parent.cnf"
    if definition.get("legacy_tls"):
        config = files("tunnelholder.tunnel").joinpath("openssl-legacy.cnf")
        assert child_env["OPENSSL_CONF"] == str(config)
        assert "Options = UnsafeLegacyServerConnect" in config.read_text(
            encoding="utf-8"
        )
    else:
        assert "OPENSSL_CONF" not in child_env
    if program == "openconnect-sso":
        assert child_env["PYTHON_KEYRING_BACKEND"] == "keyring.backends.null.Keyring"
        assert child_env["PYTHONWARNINGS"] == "ignore::UserWarning"
    else:
        assert "PYTHON_KEYRING_BACKEND" not in child_env
        assert "PYTHONWARNINGS" not in child_env

    completed = run(argv, input=b"", env=child_env, timeout=5, text=False)
    assert completed.stdout == reply.encode()
    assert calls() == [{"program": program, "args": expected_args, "home": str(home)}]
    assert login.parse(completed.stdout, definition).values["COOKIE"] == "token=="


def test_anyconnect_private_config(th_env):
    env, _ = th_env
    for parent in (env["XDG_CONFIG_HOME"], env["XDG_CONFIG_DIRS"]):
        saved = Path(parent, "openconnect-sso", "config.toml")
        saved.parent.mkdir(parents=True)
        saved.write_text('[credentials]\nusername = "alice"\n', encoding="utf-8")

    _, child_env = login.helper_command(ANYCONNECT, env=env)
    private = paths.state_dir(env) / "helper-config"
    assert child_env["XDG_CONFIG_HOME"] == str(private)
    assert stat.S_IMODE(private.stat().st_mode) == 0o700
    # openconnect-sso reads the first openconnect-sso directory in this search.
    search = [child_env["XDG_CONFIG_HOME"], *child_env["XDG_CONFIG_DIRS"].split(":")]
    found = next(p for d in search if (p := Path(d, "openconnect-sso")).exists())
    assert found == private / "openconnect-sso"
    assert not (found / "config.toml").exists()


def test_macos_globalprotect_command(th_env, monkeypatch):
    env, home = th_env
    monkeypatch.setattr(
        login, "sys", SimpleNamespace(platform="darwin", executable=sys.executable)
    )
    definition = {**GLOBALPROTECT, "entry": "gateway", "client_os": "mac"}

    argv, child_env = login.helper_command(definition, env=env)
    assert argv == [
        sys.executable,
        "-m",
        "tunnelholder.tunnel.macos_login",
        "--no-cookies",
        "--gateway",
        "--clientos",
        "Mac",
        "vpn.example.edu",
    ]
    assert child_env["PATH"].split(os.pathsep)[0] == str(home / ".local/bin")
    assert "QT_XCB_GL_INTEGRATION" not in child_env
    assert "OPENSSL_CONF" not in child_env


def test_missing_helper(th_env):
    env, home = th_env
    (home / "bin/openconnect-sso").unlink()
    with pytest.raises(ActionFailed, match="openconnect-sso") as failure:
        login.helper_command(ANYCONNECT, env=env)
    assert failure.value.exit_code == 1
    assert "th doctor" in failure.value.problems[0].fix


@pytest.mark.parametrize(
    "value",
    [
        b"$(marker-secret)",
        b"`marker-secret`",
        b"marker;secret",
        b"'marker'secret'",
        b"'marker\rsecret'",
        b"'marker\0secret'",
        b"'\xff'",
        b"''",
        b"",
    ],
)
def test_invalid_cookie(value, capsys):
    raw = ANYCONNECT_RESULT.replace(b"token==", value)
    with pytest.raises(ActionFailed, match="COOKIE") as failure:
        login.parse(raw, ANYCONNECT)
    assert failure.value.exit_code == 1
    assert "marker" not in str(failure.value)
    assert capsys.readouterr() == ("", "")


def test_duplicate_wanted_name():
    with pytest.raises(ActionFailed, match="COOKIE"):
        login.parse(ANYCONNECT_RESULT + b"\nCOOKIE=second", ANYCONNECT)


@pytest.mark.parametrize("field", [b"COOKIE", b"FINGERPRINT"])
def test_missing_field(field):
    raw = b"\n".join(
        line
        for line in ANYCONNECT_RESULT.split(b"\n")
        if not line.startswith(field + b"=")
    )
    with pytest.raises(ActionFailed, match=field.decode()):
        login.parse(raw, ANYCONNECT)


def test_lowercase_name_is_skipped(capsys):
    result = login.parse(b"cookie=marker-secret\n" + ANYCONNECT_RESULT, ANYCONNECT)
    assert result.values["COOKIE"] == "token=="
    assert capsys.readouterr() == ("", "Skipped 1 line(s) in the login result.\n")


def test_noise_in_parser_process(th_env):
    env, _ = th_env
    script = (
        "import sys\n"
        "from tunnelholder.tunnel import login\n"
        "login.parse(sys.stdin.buffer.read(), {'kind': 'anyconnect'})\n"
    )
    marker = b"marker-secret"
    raw = (b"noise " + marker + b"\n") * 500
    raw += b"UNWANTED='\xff" + marker + b"\n" + ANYCONNECT_RESULT
    completed = run(
        [sys.executable, "-c", script], input=raw, text=False, env=env, timeout=5
    )

    assert completed.stdout == b""
    assert completed.stderr == b"Skipped 500 line(s) in the login result.\n"
    assert marker not in completed.stdout + completed.stderr


def test_output_limit_and_canonical_boundary():
    tail = b"token=="
    fill = b"x" * (1024 * 1024 - len(ANYCONNECT_RESULT))
    raw = ANYCONNECT_RESULT.replace(tail, tail + fill)
    result = login.parse(raw, ANYCONNECT)
    assert login.canonical(result) == raw
    with pytest.raises(ActionFailed, match="output exceeds 1 MiB"):
        login.parse(raw + b"x", ANYCONNECT)
    with pytest.raises(ActionFailed, match="output exceeds 1 MiB"):
        login.parse(raw.decode().replace("xx", "éé", 1), ANYCONNECT)


@pytest.mark.parametrize(
    "host",
    [
        "http://h/portal:x",
        "https://h",
        "https://h/evil:x",
        "https:///portal:x",
        "https://h/extra/portal:x",
        "https://h/portal:x/extra",
        "https://:443/portal:x",
        "https://h:99999/portal:x",
    ],
)
def test_bad_globalprotect_hosts(host):
    with pytest.raises(ActionFailed, match="HOST") as failure:
        login.parse(gp_result(host), GLOBALPROTECT)
    assert host not in str(failure.value)


def test_globalprotect_host_with_port():
    result = login.parse(gp_result("https://h:443/portal:x"), GLOBALPROTECT)
    assert result.values["HOST"] == "https://h:443/portal:x"


def test_anyconnect_host_cannot_be_an_option():
    raw = ANYCONNECT_RESULT.replace(b"vpn.example.edu", b"-option")
    with pytest.raises(ActionFailed, match="HOST"):
        login.parse(raw, ANYCONNECT)


@pytest.mark.parametrize("expected_user", [None, "alice", "bob"])
def test_globalprotect_user_warning(expected_user):
    messages = []
    definition = {**GLOBALPROTECT, "user": expected_user}
    login.parse(gp_result(), definition, note=messages.append)
    if expected_user == "bob":
        assert messages == [
            "warning: GlobalProtect USER differs from the configured user."
        ]
    else:
        assert messages == []


@pytest.mark.parametrize(
    ("raw", "definition", "expected"),
    [
        (
            b"FINGERPRINT=pin\nIGNORED=data\n"
            b"COOKIE='literal $(); ` \xc3\xa9'\nHOST='vpn.example.edu'\n",
            ANYCONNECT,
            b"HOST=vpn.example.edu\nCOOKIE='literal $(); ` \xc3\xa9'\nFINGERPRINT=pin",
        ),
        (gp_result(), GLOBALPROTECT, gp_result().encode()),
    ],
)
def test_canonical_round_trip(raw, definition, expected):
    result = login.parse(raw, definition)
    canonical = login.canonical(result)
    assert canonical == expected
    assert login.parse(canonical, definition) == result
    assert result.values["COOKIE"] not in repr(result)


@pytest.mark.parametrize("version", [None, "1.2.3"])
def test_anyconnect_openconnect_args(version):
    definition = {**ANYCONNECT, "client_version": version} if version else ANYCONNECT
    result = login.parse(ANYCONNECT_RESULT, definition)
    args, host, cookie = login.openconnect_args(result, definition)
    expected = [
        "--cookie-on-stdin",
        "--protocol=anyconnect",
        "--servercert",
        "pin-sha256:pin=",
    ]
    if version:
        expected += [
            "--useragent",
            "AnyConnect Linux_64 1.2.3",
            "--version-string",
            "1.2.3",
        ]
    assert (args, host, cookie) == (expected, "vpn.example.edu", "token==")


@pytest.mark.parametrize("entry", ["portal", "gateway"])
def test_globalprotect_openconnect_args(entry):
    definition = {**GLOBALPROTECT, "entry": entry}
    result = login.parse(
        gp_result(f"https://vpn.example.edu:443/{entry}:group"), definition
    )
    args, host, cookie = login.openconnect_args(result, definition)
    assert args == [
        "--passwd-on-stdin",
        "--protocol=gp",
        "--user",
        "alice",
        "--os",
        "linux",
        "--usergroup",
        f"{entry}:group",
    ]
    assert (host, cookie) == ("https://vpn.example.edu:443", "token==")


def test_openssl_prefix():
    definition = {**GLOBALPROTECT, "legacy_tls": True}
    openssl = "OpenConnect\nUsing OpenSSL 3.0.0\n"
    config = files("tunnelholder.tunnel").joinpath("openssl-legacy.cnf")
    assert login.openssl_prefix(definition, openssl) == [f"OPENSSL_CONF={config}"]
    assert login.openssl_prefix(definition, "OpenConnect\nUsing GnuTLS 3.8.0\n") == []
    assert login.openssl_prefix(definition, "OpenConnect\n Using OpenSSL 3.0.0\n") == []
    assert login.openssl_prefix(GLOBALPROTECT, openssl) == []
    assert login.openssl_prefix(ANYCONNECT, openssl) == []


def test_openssl_resource_in_archive(tmp_path, monkeypatch):
    config = files("tunnelholder.tunnel").joinpath("openssl-legacy.cnf")
    with ZipFile(tmp_path / "app.pyz", "w") as archive:
        archive.writestr(config.name, config.read_bytes())
        monkeypatch.setattr(login, "files", lambda package: ZipPath(archive))
        definition = {**GLOBALPROTECT, "legacy_tls": True}
        with ExitStack() as resources:
            (assignment,) = login.openssl_prefix(
                definition, "Using OpenSSL 3.0.0", resources=resources
            )
            extracted = Path(assignment.removeprefix("OPENSSL_CONF="))
            assert extracted.read_bytes() == config.read_bytes()
        assert not extracted.exists()
