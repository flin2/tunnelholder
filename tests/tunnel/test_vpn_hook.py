import json
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tunnelholder.errors import ActionFailed
from tunnelholder.errors import TestIsolation as IsolationError
from tunnelholder.tunnel import vpn_hook


@pytest.fixture
def configured_hook(tmp_path, monkeypatch):
    home = tmp_path / "holder's home"
    home.mkdir()
    (home / ".tunnelholder-test-home").touch()
    runtime = home / "run"
    runtime.mkdir()
    hosts = home / "etc" / "hosts"
    hosts.parent.mkdir()
    hosts.write_text("127.0.0.1 localhost\n")
    log = home / "tunnel's.log"
    log.touch(mode=0o600)
    calls = home / "slicer calls"
    slicer = home / "a' fake slicer"
    slicer_source = f"""
import json
import os
import sys
with open({str(calls)!r}, 'a') as calls:
    selected = {{key: os.environ.get(key) for key in (
        'reason', 'TUNDEV', 'VPNGATEWAY', 'INTERNAL_IP4_ADDRESS',
        'INTERNAL_IP4_DNS', 'INTERNAL_IP6_DNS',
    )}}
    print(json.dumps([selected, sys.argv[1:]]), file=calls)
print(os.environ['SECRET_TEST_PAYLOAD'], file=sys.stderr)
raise SystemExit(int(os.environ.get('SLICER_STATUS', '0')))
"""
    interpreter = shlex.join([sys.executable, "-I", "-S", "-B", "-c", slicer_source])
    slicer.write_text(f'#!/bin/sh\nexec {interpreter} "$@"\n')
    slicer.chmod(0o700)
    ip = home / "bin" / "ip"
    ip.parent.mkdir()
    ip_source = f"""
import os
import sys
from pathlib import Path
marker = Path({str(home / "alias")!r})
args = sys.argv[1:]
if args == ["link", "show", "dev", "th-fixture"]:
    print("1: th-fixture: <UP>")
    if marker.exists() and marker.read_text():
        print("    alias " + marker.read_text())
elif args[:-1] == ["link", "set", "dev", "th-fixture", "alias"]:
    marker.write_text(args[-1])
elif args in (["-4", "route", "show", "192.0.2.57/32"],
              ["-6", "route", "show", "2001:db8::123/128"]):
    if "EXACT_ROUTE" in os.environ:
        print(args[-1], "dev outside0")
elif args in (["route", "get", "192.0.2.57"],
              ["-6", "route", "get", "2001:db8::123"]):
    print(args[-1], "dev", os.environ.get("ROUTE_DEVICE", "outside0"))
else:
    raise SystemExit(1)
"""
    interpreter = shlex.join([sys.executable, "-I", "-S", "-B", "-c", ip_source])
    ip.write_text(f'#!/bin/sh\nexec {interpreter} "$@"\n')
    ip.chmod(0o700)
    mapping_calls = home / "mapping calls"
    fail_mapping = home / "fail mapping"
    mapping_source = f"""
import json
import sys
from pathlib import Path
with open({str(mapping_calls)!r}, 'a') as calls:
    print(json.dumps(sys.argv[1:]), file=calls)
raise SystemExit(int(Path({str(fail_mapping)!r}).exists()))
"""
    resource = vpn_hook._source
    monkeypatch.setattr(
        vpn_hook,
        "_source",
        lambda name: mapping_source if name == "vpn_hosts.py" else resource(name),
    )
    env = {
        "HOME": str(home),
        "PATH": str(ip.parent),
        "XDG_RUNTIME_DIR": str(runtime),
        "TUNNELHOLDER_TEST": "1",
        "SECRET_TEST_PAYLOAD": "unvalidated payload",
    }
    return env, home, slicer, log, hosts, calls, mapping_calls, fail_mapping


def _callback(script, env, reason, **overrides):
    callback_env = {
        **env,
        "reason": reason,
        "TUNDEV": "th-fixture",
        "VPNGATEWAY": "2001:0db8::123",
        "INTERNAL_IP4_ADDRESS": "10.70.0.2",
        "INTERNAL_IP4_DNS": "10.70.0.53 10.70.0.54 10.70.0.53",
        "INTERNAL_IP6_DNS": "2001:db8::53",
        **overrides,
    }
    return subprocess.run(
        ["/bin/sh", "-c", script],
        env=callback_env,
        check=False,
        capture_output=True,
    )


@pytest.mark.parametrize("comment", [b"# line\r\n", b"# line\r", b"# caf\xe9\n"])
def test_setup_refuses_hosts_unsafe_for_disconnect(configured_hook, comment):
    env, home, slicer, log, hosts, calls, mapping_calls, _ = configured_hook
    original = hosts.read_bytes() + comment
    hosts.write_bytes(original)
    with pytest.raises(ActionFailed, match="UTF-8.*LF") as failure:
        with vpn_hook.setup("th-fixture", slicer, log, home, env):
            pytest.fail("Unsafe hosts file allowed VPN startup.")
    assert failure.value.problems[0].code == "hosts-file"
    assert hosts.read_bytes() == original
    assert not calls.exists()
    assert not mapping_calls.exists()
    assert not list(home.glob(".vpn-dns-*"))


def test_setup_accepts_utf8_hosts_without_final_newline(configured_hook):
    env, home, slicer, log, hosts, *_ = configured_hook
    original = hosts.read_bytes() + b"# caf\xc3\xa9"
    hosts.write_bytes(original)
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        assert hook.read() is None
    assert hosts.read_bytes() == original


def test_system_callback_connects_and_disconnects(configured_hook):
    env, home, slicer, log, hosts, calls, mapping_calls, _ = configured_hook
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        assert hook.read() is None
        (ready,) = home.glob(".vpn-dns-*")
        assert stat.S_IMODE(ready.stat().st_mode) == 0o600
        assert re.fullmatch(r"[0-9a-f]{32}", hook.token)
        assert _callback(hook.script, env, "pre-init").returncode == 0
        assert hook.read() is None
        result = _callback(hook.script, env, "connect")
        assert result.returncode == 0, result.stderr
        assert hook.read() == ("2001:db8::123", ("10.70.0.53", "10.70.0.54"))
        assert _callback(hook.script, env, "attempt-reconnect").returncode == 0
        assert _callback(hook.script, env, "reconnect").returncode == 0
        assert not mapping_calls.exists()
    assert not ready.exists()

    assert _callback(hook.script, env, "disconnect", TUNDEV="other").returncode == 1
    assert not mapping_calls.exists()
    assert _callback(hook.script, env, "disconnect").returncode == 0
    assert json.loads(mapping_calls.read_text()) == [
        "disconnect",
        str(hosts),
        hook.token,
    ]
    recorded = [json.loads(line) for line in calls.read_text().splitlines()]
    assert [call[0]["reason"] for call in recorded] == [
        "pre-init",
        "connect",
        "attempt-reconnect",
        "reconnect",
        "disconnect",
    ]
    for callback_env, args in recorded:
        assert callback_env["TUNDEV"] == "th-fixture"
        gateway = (
            "2001:db8::123"
            if callback_env["reason"] == "disconnect"
            else "2001:0db8::123"
        )
        assert callback_env["VPNGATEWAY"] == gateway
        assert callback_env["INTERNAL_IP4_ADDRESS"] == "10.70.0.2"
        assert callback_env["INTERNAL_IP4_DNS"] is None
        assert callback_env["INTERNAL_IP6_DNS"] is None
        assert args == [
            "-v",
            "--no-fork",
            "--no-ns-hosts",
            "--no-host-names",
            "--name",
            f"tunnelholder-{hook.token}",
        ]
    assert "unvalidated payload" not in log.read_text()


@pytest.mark.parametrize(
    ("overrides", "code", "message"),
    [
        ({"TUNDEV": "other"}, "start-failed", "wrong interface"),
        ({"SLICER_STATUS": "4"}, "start-failed", "vpn-slice failed"),
        ({"INTERNAL_IP4_DNS": ""}, "host-unresolved", "no IPv4 DNS servers"),
        ({"INTERNAL_IP4_DNS": "garbage"}, "host-unresolved", "invalid gateway or IPv4"),
        (
            {"INTERNAL_IP4_DNS": "2001:db8::53"},
            "host-unresolved",
            "invalid gateway or IPv4",
        ),
        ({"VPNGATEWAY": "garbage"}, "host-unresolved", "invalid gateway or IPv4"),
    ],
)
def test_connect_reports_only_safe_failures(configured_hook, overrides, code, message):
    env, home, slicer, log, _, calls, _, _ = configured_hook
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        result = _callback(hook.script, env, "connect", **overrides)
        assert result.returncode == 1
        assert "unvalidated payload" not in result.stderr.decode()
        with pytest.raises(ActionFailed, match=message) as failure:
            hook.read()
        assert failure.value.problems[0].code == code
    assert not list(home.glob(".vpn-dns-*"))
    assert "garbage" not in log.read_text()
    assert "unvalidated payload" not in log.read_text()
    if "TUNDEV" in overrides:
        assert not calls.exists()


@pytest.mark.parametrize(
    "overrides",
    [
        {"VPNGATEWAY": "192.0.2.57", "EXACT_ROUTE": "1"},
        {"EXACT_ROUTE": "1"},
        {"ROUTE_DEVICE": "tun5"},
        {"ROUTE_DEVICE": "vpn-other"},
        {"ROUTE_DEVICE": "th-office"},
        {"ROUTE_DEVICE": "tailscale0"},
        {"ROUTE_DEVICE": "custom"},
        {"ROUTE_DEVICE": "lo"},
        {"ROUTE_DEVICE": ""},
        {"VPNGATEWAY": "192.0.2.99"},  # Failed route inspection.
    ],
)
def test_refused_gateway_never_reaches_slicer(configured_hook, overrides):
    env, home, slicer, log, _, calls, mapping_calls, _ = configured_hook
    with vpn_hook.setup(
        "th-fixture", slicer, log, home, env, other_interfaces={"custom"}
    ) as hook:
        assert _callback(hook.script, env, "connect", **overrides).returncode == 1
        with pytest.raises(ActionFailed, match="gateway route") as failure:
            hook.read()
        assert failure.value.problems[0].code == "route-conflict"
    assert _callback(hook.script, env, "disconnect", **overrides).returncode == 0
    assert not calls.exists()
    assert mapping_calls.exists()


def test_disconnect_consumes_only_this_launch_and_gateway(configured_hook):
    env, home, slicer, log, _, calls, _, _ = configured_hook
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as one:
        assert (
            _callback(one.script, env, "connect", VPNGATEWAY="192.0.2.57").returncode
            == 0
        )
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as two:
        assert _callback(two.script, env, "connect").returncode == 1
    for hook in (two, one, one):
        assert _callback(hook.script, env, "disconnect").returncode == 0
    recorded = [json.loads(line)[0] for line in calls.read_text().splitlines()]
    assert [call["reason"] for call in recorded] == ["connect", "disconnect"]
    assert recorded[-1]["VPNGATEWAY"] == "192.0.2.57"


@pytest.mark.parametrize("failure", ["mapping", "slicer"])
def test_both_disconnect_actions_run_on_failure(configured_hook, failure):
    env, home, slicer, log, hosts, calls, mapping_calls, fail_mapping = configured_hook
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        assert _callback(hook.script, env, "connect").returncode == 0
    if failure == "mapping":
        fail_mapping.touch()
    result = _callback(
        hook.script,
        env,
        "disconnect",
        SLICER_STATUS="1" if failure == "slicer" else "0",
    )
    assert result.returncode == 1
    assert json.loads(calls.read_text().splitlines()[-1])[0]["reason"] == "disconnect"
    assert json.loads(mapping_calls.read_text()) == [
        "disconnect",
        str(hosts),
        hook.token,
    ]


def test_callback_only_uses_the_test_ip(configured_hook):
    env, home, slicer, log, *_ = configured_hook
    env["PATH"] = str(home / "empty")
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        assert _callback(hook.script, env, "connect").returncode == 0
        assert _callback(hook.script, env, "disconnect").returncode == 0
    ip = home / "bin" / "ip"
    ip.unlink()
    ip.symlink_to(slicer)
    with (
        pytest.raises(ActionFailed, match="inside HOME/bin"),
        vpn_hook.setup("th-fixture", slicer, log, home, env),
    ):
        pytest.fail("A test callback must never run an external ip.")


def test_callback_cannot_write_a_reused_path(configured_hook):
    env, home, slicer, log, *_ = configured_hook
    with vpn_hook.setup("th-fixture", slicer, log, home, env) as hook:
        (ready,) = home.glob(".vpn-dns-*")
        ready.unlink()
        ready.touch(mode=0o600)
        result = _callback(hook.script, env, "connect")
        assert result.returncode == 1
        assert hook.read() is None
        assert ready.read_bytes() == b""
    ready.touch(mode=0o600)
    assert _callback(hook.script, env, "connect").returncode == 1
    assert ready.read_bytes() == b""


def test_hosts_cli_targets_only_marked_test_home(configured_hook):
    env, home, _, _, hosts, *_ = configured_hook
    assert vpn_hook.hosts_path({}) == Path("/etc/hosts")
    assert vpn_hook.hosts_path(env) == hosts.resolve()
    args = vpn_hook.hosts_command(env, "publish", "token", "owner")
    assert args == [
        os.path.abspath(sys.executable),
        "-I",
        "-S",
        "-B",
        "-c",
        vpn_hook._source("vpn_hosts.py"),
        "publish",
        str(hosts),
        "token",
        "owner",
    ]
    hosts.unlink()
    hosts.symlink_to(home.parent / "outside")
    with pytest.raises(IsolationError):
        vpn_hook.hosts_path(env)
    (home / ".tunnelholder-test-home").unlink()
    with pytest.raises(IsolationError):
        vpn_hook.hosts_path(env)
