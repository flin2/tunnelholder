import subprocess
import sys

import pytest

from tunnelholder import cli
from tunnelholder.errors import ActionFailed

# Update this set when a command's implementation lands.
DELIVERED: set[str] = {
    "config init",
    "config check",
    "config show",
    "config path",
    "holder create",
    "holder start",
    "holder stop",
    "holder restart",
    "holder status",
    "holder delete",
    "holder provision",
    "holder update",
    "ssh show",
    "key unlock",
    "key lock",
    "key status",
    "master up",
    "master down",
    "master status",
    "ssh install",
    "ssh remove",
    "ssh check",
    "agent hello",
    "agent request",
    "agent report",
    "agent start",
    "agent ready",
    "agent feed",
    "agent stop",
    "agent namespace",
    "agent relay",
    "agent namespace-openvpn",
    "agent credentials",
    "agent answer",
    "tunnel up",
    "tunnel down",
    "tunnel status",
    "status",
    "check",
    "doctor",
}

# Command, positionals, options, loads config, hidden, delivering package.
SURFACE = (
    ("config init", "", "", False, False, "foundation/config"),
    ("config check", "", "--json", True, False, "foundation/config"),
    ("config show", "", "", True, False, "foundation/config"),
    ("config path", "", "--json", False, False, "foundation/config"),
    ("holder create", "NAME?", "", True, False, "holders/lima"),
    ("holder start", "NAME?", "--json", True, False, "holders/lima"),
    ("holder stop", "NAME?", "--json", True, False, "holders/lima"),
    ("holder restart", "NAME?", "", True, False, "holders/lima"),
    ("holder status", "NAME?", "", True, False, "holders/lima"),
    ("holder delete", "NAME", "--yes", True, False, "holders/lima"),
    ("holder provision", "NAME?", "", True, False, "holders/provision"),
    ("holder update", "NAME?", "", True, False, "holders/tailnet"),
    (
        "tunnel up",
        "NAME",
        "--on HOLDER --replace --json --no-input",
        True,
        False,
        "tunnels/openconnect",
    ),
    (
        "tunnel down",
        "NAME",
        "--on HOLDER --json --no-input",
        True,
        False,
        "tunnels/openconnect",
    ),
    ("tunnel status", "NAME?", "--on HOLDER", True, False, "tunnels/openconnect"),
    ("ssh show", "", "", True, False, "ssh/render"),
    ("ssh install", "", "--dry-run", True, False, "ssh/install"),
    ("ssh remove", "", "", False, False, "ssh/install"),
    ("ssh check", "", "", True, False, "ssh/check"),
    ("key unlock", "NAME? DURATION?", "", True, False, "ssh/keys"),
    ("key lock", "NAME?", "--json", True, False, "ssh/keys"),
    ("key status", "NAME?", "", True, False, "ssh/keys"),
    ("master up", "ALIAS*", "--json --no-input", True, False, "ssh/masters"),
    ("master down", "ALIAS*", "--json", True, False, "ssh/masters"),
    ("master status", "ALIAS*", "", True, False, "ssh/masters"),
    ("status", "", "--json", True, False, "sight/status"),
    ("check", "NAME*", "--no-login --json", True, False, "sight/check"),
    ("doctor", "", "--json", True, False, "sight/doctor"),
    ("agent hello", "", "", False, True, "tunnels/interface"),
    ("agent request", "", "", False, True, "tunnels/interface"),
    ("agent report", "", "", False, True, "tunnels/interface"),
    ("agent start", "ID", "", False, True, "tunnels/handoff"),
    ("agent ready", "ID", "", False, True, "tunnels/handoff"),
    ("agent feed", "ID", "", False, True, "tunnels/handoff"),
    ("agent stop", "NAME KIND", "", False, True, "tunnels/openconnect"),
    (
        "agent namespace",
        "NAME ADDRESS*",
        "--device DEVICE --ready FILE",
        False,
        True,
        "rootless/namespace",
    ),
    (
        "agent relay",
        "TUNNEL HOST PORT",
        "--holder HOLDER",
        False,
        True,
        "rootless/relay",
    ),
    ("agent namespace-openvpn", "NAME", "--ready FILE", False, True, "openvpn/helper"),
    ("agent credentials", "NAME", "--request ID", False, True, "openvpn/answer"),
    ("agent answer", "NAME", "--holder HOLDER", True, True, "openvpn/answer"),
)


def test_registered_commands():
    registered = tuple(
        (
            entry.name,
            " ".join(p.name.upper() + (p.nargs or "") for p in entry.positionals),
            " ".join(
                f"{o.flag} {o.metavar}" if o.metavar else o.flag for o in entry.options
            ),
            entry.loads_config,
            entry.hidden,
            entry.label,
        )
        for entry in cli.COMMANDS
    )
    assert registered == SURFACE
    for entry in cli.COMMANDS:
        if entry.name in DELIVERED:
            assert callable(cli._resolve_handler(entry))
        else:
            with pytest.raises(ActionFailed) as failure:
                cli._resolve_handler(entry)
            assert failure.value.problems[0].code == "not-implemented"


@pytest.fixture
def isolated_env(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name in ("ssh", "sudo", "limactl", "openconnect", "tailscale", "uname"):
        script = fake_bin / name
        script.write_text('#!/bin/sh\nprintf "%s\\n" "$0" >> "$CALL_LOG"\n')
        script.chmod(0o755)
    return {
        "PATH": str(fake_bin),
        "HOME": str(tmp_path / "missing-home"),
        "CALL_LOG": str(tmp_path / "calls"),
    }


VISIBLE = [name for name, _, _, _, hidden, _ in SURFACE if not hidden]
GROUPS = list(dict.fromkeys(name.split()[0] for name in VISIBLE if " " in name))


@pytest.mark.parametrize("command", ["", *GROUPS, *VISIBLE])
def test_help_has_no_side_effects(command, isolated_env, tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "tunnelholder", *command.split(), "--help"],
        capture_output=True,
        text=True,
        env=isolated_env,
        timeout=10,
        check=True,
    )
    assert result.stdout.startswith("usage: " + " ".join(["th", *command.split()]))
    assert "agent" not in result.stdout
    assert result.stderr == ""
    assert not (tmp_path / "missing-home").exists()
    assert not (tmp_path / "calls").exists()


@pytest.mark.parametrize("name", ["agent", "agent hello"])
def test_direct_hidden_help_is_public(name, capsys):
    assert cli.main(["-h"]) == 0
    public = capsys.readouterr()
    assert cli.main([*name.split(), "-h"]) == 0
    assert capsys.readouterr() == public


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["unknown"],
        ["holder", "status", "--unknown"],
        ["holder", "status", "--json"],
        ["holder", "delete"],
        ["tunnel", "up", "office", "--on"],
        ["tunnel", "status", "--on"],
        ["tunnel", "status", "--json"],
        ["ssh", "install", "--dry"],
    ],
)
def test_usage_errors(argv, capsys):
    assert cli.main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: th" in captured.err
    assert "error: " in captured.err
    assert "agent" not in captured.err


def test_bare_group_is_usage_error(capsys):
    leaf = cli.Command("group", "leaf", "test command", "missing:run", "test/package")
    assert cli.main(["group"], commands=(leaf,)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("usage: th group ")
    assert "error: " in captured.err
