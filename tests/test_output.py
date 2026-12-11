import json
import sys

import pytest

from tunnelholder import __version__, cli, output
from tunnelholder.errors import ActionFailed, ConfigError, Problem, Unhealthy

JSON = cli.Option("--json", "write a JSON result")


def command(
    function,
    *,
    group=None,
    module=__name__,
    loads_config=False,
    options=(JSON,),
    hidden=False,
):
    return cli.Command(
        group,
        "example",
        "test command",
        f"{module}:{function}",
        "test/package",
        options=options,
        loads_config=loads_config,
        hidden=hidden,
    )


def success(ctx):
    output.note("note")
    output.warn("warning")
    return {
        "name": ctx.command,
        "json": ctx.json,
        "flag": ctx.args.json,
        "env": ctx.env["TEST_MARKER"],
    }


def invalid_config(ctx):
    raise ConfigError(
        [
            Problem("name", "invalid name"),
            Problem("port", "invalid port", "Choose a port."),
        ]
    )


def unexpected_output(ctx):
    output.out("unexpected")


def interrupted(ctx):
    raise KeyboardInterrupt


def human_success(ctx):
    output.out("result")


PROTOCOL_REPLY = {
    "interface": 2,
    "ready": False,
    "problems": [{"code": "fault", "message": "failed", "fix": "Try again."}],
}


def protocol_failure(ctx):
    output.out(json.dumps(PROTOCOL_REPLY))
    raise ActionFailed(Problem("fault", "failed", "Try again."))


REPORT = {
    "checks": [
        {"group": "holders", "subject": "vm", "result": "fail", "detail": "down"},
        {"group": "tunnels", "subject": "office", "result": "skipped", "detail": None},
    ]
}


def unhealthy_report(ctx):
    raise Unhealthy(
        Problem("holder-unreachable", "vm is down", "Start vm."), data=REPORT
    )


def read_envelope(captured, *, command_name="example", ok=False, data=None):
    envelope = json.loads(captured.out)
    assert captured.out.endswith("\n")
    assert len(captured.out.splitlines()) == 1
    assert set(envelope) == {"tunnelholder", "command", "ok", "data", "problems"}
    assert envelope["tunnelholder"] == __version__
    assert envelope["command"] == command_name
    assert envelope["ok"] is ok
    if not ok:
        assert envelope["data"] == (data or {})
    return envelope


def test_success_envelope(monkeypatch, capsys):
    monkeypatch.setenv("TEST_MARKER", "present")
    assert cli.main(["example", "--json"], commands=(command("success"),)) == 0
    captured = capsys.readouterr()
    envelope = read_envelope(captured, ok=True)
    assert envelope["data"] == {
        "name": "example",
        "json": True,
        "flag": True,
        "env": "present",
    }
    assert envelope["problems"] == []
    assert captured.err == "note\nwarning: warning\n"


@pytest.mark.parametrize(
    ("module", "function"),
    [
        ("uninstalled_test_package.nested.commands", "run"),
        ("tunnelholder.uninstalled_test_area.commands", "run"),
        (__name__, "missing_handler"),
    ],
)
def test_pending_envelope(module, function, capsys):
    commands = (command(function, module=module, loads_config=True),)
    assert cli.main(["example", "--json"], commands=commands) == 1
    captured = capsys.readouterr()
    envelope = read_envelope(captured)
    assert envelope["problems"] == [
        {
            "code": "not-implemented",
            "message": "not implemented yet (test/package)",
            "fix": None,
        },
    ]
    assert captured.err == ""


def test_unhealthy_report_envelope(capsys):
    assert cli.main(["example", "--json"], commands=(command("unhealthy_report"),)) == 1
    envelope = read_envelope(capsys.readouterr(), data=REPORT)
    assert envelope["problems"] == [
        {"code": "holder-unreachable", "message": "vm is down", "fix": "Start vm."},
    ]


def test_config_error_envelope(capsys):
    assert cli.main(["example", "--json"], commands=(command("invalid_config"),)) == 2
    envelope = read_envelope(capsys.readouterr())
    assert envelope["problems"] == [
        {"code": "name", "message": "invalid name", "fix": None},
        {"code": "port", "message": "invalid port", "fix": "Choose a port."},
    ]


@pytest.mark.parametrize(
    "arguments", [["--unknown", "--json"], ["--json=bad", "--json"]]
)
def test_usage_envelope(arguments, capsys):
    commands = (command("success", group="test"),)
    assert cli.main(["test", "example", *arguments], commands=commands) == 2
    captured = capsys.readouterr()
    envelope = read_envelope(captured, command_name="test example")
    assert envelope["problems"][0]["code"] == "usage"
    assert "usage: th test example" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        ["example", "--js", "--unknown"],
        ["example", "--", "--json"],
        ["--json", "invalid"],
        ["--json", "example", "--unknown"],
    ],
)
def test_usage_does_not_enable_json_outside_the_command_option(argv, capsys):
    assert cli.main(argv, commands=(command("success"),)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: th" in captured.err


def test_cannot_write_human_output_in_json_mode(capsys):
    with pytest.raises(RuntimeError, match=r"out\(\) cannot be used with --json"):
        cli.main(["example", "--json"], commands=(command("unexpected_output"),))
    assert capsys.readouterr().out == ""
    output.out("ordinary output")
    assert capsys.readouterr().out == "ordinary output\n"


def test_human_success(capsys):
    assert cli.main(["example"], commands=(command("human_success"),)) == 0
    captured = capsys.readouterr()
    assert captured.out == "result\n"
    assert captured.err == ""


def test_output_survives_failure(capsys):
    commands = (command("protocol_failure", group="agent", options=(), hidden=True),)
    assert cli.main(["agent", "example"], commands=commands) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == PROTOCOL_REPLY
    assert len(captured.out.splitlines()) == 1
    assert captured.err == "error: failed\nTry again.\n"


@pytest.mark.parametrize("json_mode", [False, True])
def test_interrupt(json_mode, capsys):
    argv = ["example", "--json"] if json_mode else ["example"]
    assert cli.main(argv, commands=(command("interrupted"),)) == 1
    captured = capsys.readouterr()
    if json_mode:
        assert read_envelope(captured)["problems"] == [
            {"code": "interrupted", "message": "interrupted", "fix": None},
        ]
    else:
        assert captured.out == ""
        assert captured.err == "error: interrupted\n"


def read_config(ctx):
    return {"config": ctx.config}


def test_config_hook(monkeypatch, tmp_path, capsys):
    config_path = tmp_path / "settings.toml"
    monkeypatch.setenv("TUNNELHOLDER_CONFIG", str(config_path))
    calls = []

    def load_config(path):
        calls.append(path)
        return {"value": "loaded"}

    monkeypatch.setattr(cli, "_load_config", load_config)
    assert cli.main(["example", "--json"], commands=(command("read_config"),)) == 0
    assert read_envelope(capsys.readouterr(), ok=True)["data"] == {"config": None}
    assert (
        cli.main(
            ["example", "--json"],
            commands=(command("missing_handler", loads_config=True),),
        )
        == 1
    )
    capsys.readouterr()
    assert calls == []
    assert (
        cli.main(
            ["example", "--json"], commands=(command("read_config", loads_config=True),)
        )
        == 0
    )
    assert read_envelope(capsys.readouterr(), ok=True)["data"] == {
        "config": {"value": "loaded"}
    }
    assert calls == [config_path]


@pytest.mark.parametrize("broken_file", ["__init__.py", "commands.py"])
def test_import_error_in_existing_package_propagates(
    broken_file, monkeypatch, tmp_path, capsys
):
    package = tmp_path / "broken_package"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "commands.py").touch()
    (package / broken_file).write_text("raise ImportError('broken handler import')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    commands = (command("run", module="broken_package.commands"),)
    try:
        with pytest.raises(ImportError, match="broken handler import"):
            cli.main(["example", "--json"], commands=commands)
        assert capsys.readouterr().out == ""
    finally:
        sys.modules.pop("broken_package", None)


def test_help_does_not_resolve_handler(monkeypatch, capsys):
    def fail_if_called(module_name):
        pytest.fail(f"help looked for handler module {module_name}")

    monkeypatch.setattr(cli, "find_spec", fail_if_called)
    assert cli.main(["example", "--help"], commands=(command("success"),)) == 0
    assert capsys.readouterr().out.startswith("usage: th example")
