import errno
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from tunnelholder import paths
from tunnelholder.errors import ActionFailed
from tunnelholder.holder import interface, records
from tunnelholder.tunnel import openconnect, openvpn

_REQUEST_ID = "f123456789abcdef01234567"


@pytest.fixture
def tunnel(th_env, state):
    env, home = th_env
    directory = paths.state_dir(env) / "tunnels"
    executable = home / "bin" / "openconnect"
    pid_file = directory / "campus.pid"
    args = [str(executable), "--interface", "th-campus", "--pid-file", str(pid_file)]
    pid = int(
        state.update(lambda data: state.start_process(data, args, start_time=12345))
    )
    definition = {"name": "campus", "kind": "anyconnect", "server": "vpn.example.edu"}
    record = records.make_record(
        definition,
        pid=pid,
        executable=executable,
        interface="th-campus",
        pid_file=pid_file,
        log=directory / "campus.log",
        user="alice",
        client="lab",
        env=env,
    )
    return record, paths.proc_root(env) / str(pid)


def _cmdline(process, *args):
    (process / "cmdline").write_bytes(os.fsencode("\0".join(args) + "\0"))


def _stat(process, comm, start):
    text = " ".join([f"{process.name} ({comm}) S", *(["0"] * 18), start])
    (process / "stat").write_text(text + "\n", encoding="utf-8")


def test_match_with_comm_containing_spaces_and_parentheses(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    _stat(process, "one ) two (three)", record["pid_start"])
    assert records.match(record, env) == records.Match("running")


def test_reused_pid_is_gone(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    _stat(process, "openconnect", "67890")
    assert records.match(record, env) == records.Match("gone")


def test_absent_pid_is_gone(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    shutil.rmtree(process)
    assert records.match(record, env) == records.Match("gone")


@pytest.mark.parametrize(("live", "expected"), [(True, "mismatch"), (False, "gone")])
def test_hidden_process_directory(th_env, tunnel, monkeypatch, live, expected):
    env, home = th_env
    record, _ = tunnel
    if live:
        pid = 1
    else:
        child = subprocess.Popen([sys.executable, "-c", ""])
        child.wait()
        pid = child.pid

    def hidden(process):
        raise FileNotFoundError(errno.ENOENT, "No such file or directory")

    monkeypatch.setattr(records, "_open_process", hidden)
    real = {"HOME": str(home), "XDG_STATE_HOME": env["XDG_STATE_HOME"]}
    assert records.match({**record, "pid": pid}, real).state == expected


def test_hidden_process_without_signal_permission(
    th_env, tunnel, namespace_record, monkeypatch
):
    env, home = th_env
    system, _ = tunnel
    namespace, _ = namespace_record

    def hidden(process):
        raise FileNotFoundError(errno.ENOENT, "No such file or directory")

    def denied(pid, signal):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(records, "_open_process", hidden)
    monkeypatch.setattr(os, "kill", denied)
    real = {"HOME": str(home), "XDG_STATE_HOME": env["XDG_STATE_HOME"]}
    assert records.match(system, real).state == "mismatch"
    assert records.match(namespace, real) == records.Match("gone")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux procfs")
def test_replaced_executable_still_runs(th_env, tmp_path):
    env, home = th_env
    real = {"HOME": str(home), "XDG_STATE_HOME": env["XDG_STATE_HOME"]}
    python = Path(os.path.realpath(sys.executable))
    executable = tmp_path / "openconnect"
    shutil.copy2(python, executable)
    pid_file = tmp_path / "th-x.pid"
    child = subprocess.Popen(
        [executable, "-c", "import time; time.sleep(60)"]
        + ["--interface", "th-x", "--pid-file", str(pid_file)],
        env={"PYTHONHOME": sys.base_prefix},
    )
    try:
        record = records.make_record(
            {"name": "campus"},
            pid=child.pid,
            executable=executable,
            interface="th-x",
            pid_file=pid_file,
            log=tmp_path / "campus.log",
            user="alice",
            client="lab",
            env=real,
        )
        assert records.match(record, real).state == "running"
        shutil.copy2(python, tmp_path / "upgrade")
        (tmp_path / "upgrade").replace(executable)
        assert os.readlink(f"/proc/{child.pid}/exe").endswith(" (deleted)")
        assert records.match(record, real).state == "running"
    finally:
        child.kill()
        child.wait()


def test_inline_options_match(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    _cmdline(
        process,
        record["executable"],
        "--interface=th-campus",
        f"--pid-file={record['pid_file']}",
        "--writepid=irrelevant-to-openconnect",
    )
    assert records.match(record, env) == records.Match("running")


@pytest.mark.parametrize(
    "options",
    [
        [
            "--interface",
            "th-campus",
            "--interface=th-campus",
            "--pid-file",
            "{pid_file}",
        ],
        ["--interface=other", "--pid-file", "{pid_file}"],
        ["--interface", "th-campus"],
        [
            "--interface",
            "th-campus",
            "--pid-file={pid_file}",
            "--pid-file",
            "{pid_file}",
        ],
    ],
)
def test_option_mismatch_names_the_record(th_env, tunnel, options):
    env, _ = th_env
    record, process = tunnel
    path = records.write(record, env)
    _cmdline(
        process,
        record["executable"],
        *(option.format(pid_file=record["pid_file"]) for option in options),
    )
    assert records.match(record, env) == records.Match("mismatch", path)


def test_different_executable_is_mismatch(th_env, tunnel):
    env, home = th_env
    record, process = tunnel
    exe = process / "exe"
    exe.unlink()
    exe.symlink_to(home / "bin" / "ssh")
    assert records.match(record, env) == records.Match(
        "mismatch", paths.state_dir(env) / "tunnels" / "campus.json"
    )


def test_relative_exe_link_matches(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    exe = process / "exe"
    exe.unlink()
    exe.symlink_to(os.path.relpath(record["executable"], process))
    assert records.match(record, env) == records.Match("running")


def test_missing_stat_in_existing_process_is_mismatch(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    (process / "stat").unlink()
    assert records.match(record, env).state == "mismatch"


@pytest.mark.parametrize(
    ("owner", "argv0", "comm", "expected"),
    [
        (0, None, "openconnect", "running"),
        (0, None, "openconnect-other", "mismatch"),
        (0, "openconnect", "openconnect", "mismatch"),
        (1000, None, "openconnect", "mismatch"),
    ],
)
def test_permission_fallback(th_env, tunnel, monkeypatch, owner, argv0, comm, expected):
    env, _ = th_env
    record, process = tunnel
    _cmdline(
        process,
        argv0 or record["executable"],
        "--interface",
        record["interface"],
        "--pid-file",
        record["pid_file"],
    )
    (process / "comm").write_text(comm + "\n", encoding="utf-8")
    _deny_executable(monkeypatch, process, owner)
    assert records.match(record, env).state == expected


def _deny_executable(monkeypatch, process, owner):
    real_readlink = os.readlink
    real_fstat = os.fstat
    process_info = process.stat()

    def readlink(path, *, dir_fd=None):
        if path == "exe" and dir_fd is not None:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_readlink(path, dir_fd=dir_fd)

    def fstat(fd):
        info = real_fstat(fd)
        if os.path.samestat(info, process_info):
            fields = list(info)
            fields[4] = owner
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "readlink", readlink)
    monkeypatch.setattr(os, "fstat", fstat)


def test_round_trip_and_remove(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    assert records.read("campus", env) is None
    assert not paths.state_dir(env).exists()
    path = records.write(record, env)
    assert path == paths.state_dir(env) / "tunnels" / "campus.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert records.read("campus", env) == record
    assert record["record"] == record["interface_version"] == 3
    assert record["request"] is None
    assert (record["mode"], record["helper"], record["addresses"]) == (
        "system",
        None,
        None,
    )
    assert record["pid_start"] == "12345"
    assert datetime.fromisoformat(record["started"]).utcoffset() == timedelta(0)
    assert record["requested_by"] == {
        "user": "alice",
        "client": "lab",
        "ssh_client": None,
    }
    records.write({**record, "pid_start": "67890"}, env)
    assert records.read("campus", env)["pid_start"] == "67890"
    records.remove("campus", env)
    records.remove("campus", env)
    assert records.read("campus", env) is None
    assert list(path.parent.iterdir()) == []


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("kind", ["anyconnect", "tailscale"])
def test_legacy_record_is_read_listed_and_stopped(
    th_env, tunnel, run_th, calls, version, kind
):
    env, _ = th_env
    record, process = tunnel
    path = records.write(record, env)
    expected = record.copy()
    del expected["request"]
    expected.update(record=version, interface_version=version)
    legacy = expected.copy()
    if version == 1:
        for key in ("mode", "helper", "addresses"):
            del legacy[key]
    path.write_text(json.dumps(legacy), encoding="utf-8")
    loaded = records.read("campus", env)
    assert loaded == expected
    assert records.list(env) == [loaded]
    assert records.match(loaded, env).state == "running"
    with pytest.raises(ActionFailed, match="unknown record version"):
        records.write(loaded, env)
    assert json.loads(path.read_text(encoding="utf-8")) == legacy

    original = (process / "cmdline").read_bytes()
    (process / "cmdline").write_bytes(original.replace(b"th-campus\0", b"other\0"))
    blocked = run_th("agent", "stop", "campus", kind)
    assert blocked.returncode == 1 and "process identity mismatch" in blocked.stderr
    assert all(call["program"] != "sudo" for call in calls())
    assert path.exists()

    (process / "cmdline").write_bytes(original)
    stopped = run_th("agent", "stop", "campus", kind)
    assert stopped.returncode == 0, stopped.stderr
    assert records.match(loaded, env).state == "gone"
    assert not path.exists()
    assert any(
        call["args"] == ["-n", "kill", "-INT", str(record["pid"])]
        for call in calls()
        if call["program"] == "sudo"
    )


def test_tailscale_stop_after_vpn_exited(th_env, tunnel, run_th, state):
    env, _ = th_env
    record, process = tunnel
    records.write(record, env)
    shutil.rmtree(process)
    state.update(lambda data: data.update(backend_state="Running"))
    result = run_th("agent", "stop", "campus", "tailscale")
    assert result.returncode == 0, result.stderr
    assert state.load()["backend_state"] == "Stopped"


def test_unknown_record_version_is_invalid(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    path = records.write(record, env)
    path.write_text(json.dumps({**record, "record": 4}), encoding="utf-8")
    with pytest.raises(ActionFailed, match="unknown record version") as failure:
        records.read("campus", env)
    assert failure.value.problems[0].code == "invalid-record"
    assert records.list(env) == []


@pytest.fixture(params=["system", "namespace"])
def openvpn_record(th_env, state, request):
    env, home = th_env
    mode = request.param
    definition = {
        "name": "campus",
        "kind": "openvpn",
        "hosts": ["office.example.org"],
        "remotes": [["vpn.example.org", 1194, "udp"]],
        "credentials": "client",
        "user": None,
    }
    directory = paths.state_dir(env) / "tunnels"
    executable = (home / "bin/openvpn").resolve()
    executable.touch()
    pid_file = directory / "campus.pid"
    args = [str(executable), "--writepid", str(pid_file), "--dev", "th-campus"]
    pid = int(
        state.update(lambda data: state.start_process(data, args, start_time=12345))
    )
    helper = addresses = None
    if mode == "namespace":
        helper_pid = int(
            state.update(
                lambda data: state.start_process(data, ["helper"], start_time=123)
            )
        )
        helper = {"pid": helper_pid, "pid_start": "123"}
        addresses = {"office.example.org": ["192.0.2.20"]}
    record = records.make_record(
        definition,
        pid=pid,
        executable=executable,
        interface="th-campus",
        pid_file=pid_file,
        log=directory / "campus.log",
        user="alice",
        client="lab",
        mode=mode,
        helper=helper,
        addresses=addresses,
        request=_REQUEST_ID,
        env=env,
    )
    return record, paths.proc_root(env) / str(pid)


def test_stop_after_concurrent_openvpn_start(th_env, openvpn_record, monkeypatch):
    env, _ = th_env
    record, _ = openvpn_record
    change = openconnect._change
    stop = Mock()

    @contextmanager
    def after_start(env):
        with change(env):
            records.write(record, env)
        with change(env) as directory:
            yield directory
            stop.assert_called_once_with("campus", record, env)

    monkeypatch.setattr(openconnect, "_change", after_start)
    monkeypatch.setattr(openvpn, "stop", stop)
    args = SimpleNamespace(name="campus", kind="anyconnect")
    interface.stop(SimpleNamespace(args=args, env=env))


def test_openvpn_record_round_trip(th_env, openvpn_record):
    env, _ = th_env
    record, process = openvpn_record
    records.write(record, env)
    assert records.read("campus", env) == record
    assert record["record"] == record["interface_version"] == 3
    assert record["request"] == _REQUEST_ID
    assert record["definition"]["remotes"] == [["vpn.example.org", 1194, "udp"]]
    assert record["executable"] == os.readlink(process / "exe")
    assert records.match(record, env).state == "running"

    _cmdline(
        process,
        record["executable"],
        f"--writepid={record['pid_file']}",
        "--dev=th-campus",
    )
    exe = process / "exe"
    exe.unlink()
    exe.symlink_to(record["executable"] + " (deleted)")
    assert records.match(record, env).state == "running"
    _stat(process, "openvpn", "67890")
    assert records.match(record, env).state == "gone"


@pytest.mark.parametrize(
    "request_value", [None, "f" * 23, "f" * 25, "F" * 24, 42, True]
)
def test_invalid_openvpn_record_request(th_env, openvpn_record, request_value):
    env, _ = th_env
    record, _ = openvpn_record
    with pytest.raises(ActionFailed, match="invalid request ID"):
        records.write({**record, "request": request_value}, env)


def test_missing_request_field_is_invalid(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    path = records.write(record, env)
    del record["request"]
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ActionFailed, match="unexpected fields"):
        records.read("campus", env)


def test_openconnect_record_must_have_null_request(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    with pytest.raises(ActionFailed, match="invalid request ID"):
        records.write({**record, "request": _REQUEST_ID}, env)


@pytest.mark.parametrize(
    "options",
    [
        ["--writepid", "{pid_file}", "--writepid={pid_file}", "--dev=th-campus"],
        ["--writepid", "{pid_file}", "--dev", "th-campus", "--dev=th-campus"],
        ["--writepid", "{pid_file}", "--dev", "other"],
        ["--pid-file", "{pid_file}", "--dev", "th-campus"],
        ["--writepid", "{pid_file}"],
    ],
)
def test_openvpn_option_mismatch(th_env, openvpn_record, options):
    env, _ = th_env
    record, process = openvpn_record
    _cmdline(
        process,
        record["executable"],
        *(option.format(pid_file=record["pid_file"]) for option in options),
    )
    assert records.match(record, env).state == "mismatch"


def test_openvpn_executable_mismatch(th_env, openvpn_record):
    env, home = th_env
    record, process = openvpn_record
    exe = process / "exe"
    exe.unlink()
    exe.symlink_to(home / "bin/openconnect")
    assert records.match(record, env).state == "mismatch"


@pytest.mark.parametrize(
    "owner, comm, argv0",
    [
        (0, "openvpn", None),
        (0, "openconnect", None),
        (0, "openvpn", "another-executable"),
        (1000, "openvpn", None),
    ],
)
def test_openvpn_unreadable_executable(
    th_env, openvpn_record, monkeypatch, owner, comm, argv0
):
    env, _ = th_env
    record, process = openvpn_record
    _cmdline(
        process,
        argv0 or record["executable"],
        "--writepid",
        record["pid_file"],
        "--dev",
        record["interface"],
    )
    (process / "comm").write_text(comm + "\n", encoding="utf-8")
    _deny_executable(monkeypatch, process, owner)
    fallback = (
        record["mode"] == "system"
        and owner == 0
        and comm == "openvpn"
        and argv0 is None
    )
    assert records.match(record, env).state == ("running" if fallback else "mismatch")


def _make_namespace_record(record, env, **fields):
    return records.make_record(
        {**record["definition"], "hosts": ["lab.example.org"]},
        pid=record["pid"],
        executable=Path(record["executable"]).with_name("missing-launcher"),
        interface=record["interface"],
        pid_file=Path(record["pid_file"]),
        log=Path(record["log"]),
        user="alice",
        client="lab",
        mode="namespace",
        addresses={"lab.example.org": ["192.0.2.2", "192.0.2.1"]},
        env=env,
        **fields,
    )


@pytest.fixture
def namespace_record(th_env, tunnel, state):
    env, _ = th_env
    record, process = tunnel
    pid = int(
        state.update(lambda data: state.start_process(data, ["helper"], start_time=123))
    )
    namespace = _make_namespace_record(
        record, env, helper={"pid": pid, "pid_start": "123"}
    )
    return namespace, process


@pytest.mark.parametrize(
    "options,expected",
    [
        (["--script-tun", "--pid-file", "{pid_file}"], "running"),
        (["--script-tun", "--pid-file={pid_file}"], "running"),
        (["--pid-file", "{pid_file}"], "mismatch"),
        (
            ["--script-tun", "--pid-file={pid_file}", "--pid-file", "{pid_file}"],
            "mismatch",
        ),
        (["--script-tun", "--pid-file=other"], "mismatch"),
    ],
)
def test_namespace_process_options(th_env, namespace_record, options, expected):
    env, _ = th_env
    record, process = namespace_record
    _cmdline(
        process,
        record["executable"],
        *(option.format(pid_file=record["pid_file"]) for option in options),
    )
    assert records.match(record, env).state == expected


@pytest.mark.parametrize("exe", ["other", "deleted", "unreadable"])
def test_namespace_executable_identity(th_env, namespace_record, monkeypatch, exe):
    env, home = th_env
    record, process = namespace_record
    _cmdline(
        process, record["executable"], "--script-tun", "--pid-file", record["pid_file"]
    )
    if exe == "unreadable":
        real_readlink = os.readlink

        def readlink(path, *, dir_fd=None):
            if path == "exe" and dir_fd is not None:
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_readlink(path, dir_fd=dir_fd)

        monkeypatch.setattr(os, "readlink", readlink)
    else:
        link = process / "exe"
        link.unlink()
        link.symlink_to(
            record["executable"] + " (deleted)"
            if exe == "deleted"
            else home / "bin" / "ssh"
        )
    assert records.match(record, env).state == (
        "running" if exe == "deleted" else "mismatch"
    )


def test_namespace_record_round_trip_and_helper_identity(
    th_env, tunnel, namespace_record
):
    env, _ = th_env
    record, process = namespace_record
    assert record["executable"] == os.readlink(process / "exe")
    assert record["mode"] == "namespace"
    assert record["addresses"] == {"lab.example.org": ["192.0.2.2", "192.0.2.1"]}
    records.write(record, env)
    assert records.read("campus", env) == record
    assert records.helper_state(record, env) == "running"
    helper_process = paths.proc_root(env) / str(record["helper"]["pid"])
    _stat(helper_process, "helper", "456")
    assert records.helper_state(record, env) == "gone"
    assert records.helper_state(tunnel[0], env) is None
    _stat(process, "openconnect", "67890")
    assert records.match(record, env).state == "gone"


def test_make_namespace_record_requires_exe_link(th_env, tunnel):
    env, _ = th_env
    record, process = tunnel
    (process / "exe").unlink()
    with pytest.raises(ActionFailed) as failure:
        _make_namespace_record(record, env)
    assert failure.value.problems[0].code == "process-identity"


@pytest.mark.parametrize(
    "fields",
    [
        {"mode": "other"},
        {"mode": "system"},
        {"helper": None},
        {"helper": {"pid": True, "pid_start": "123"}},
        {"helper": {"pid": 42, "pid_start": "start"}},
        {"addresses": None},
        {"addresses": {"wrong.example.org": ["192.0.2.1"]}},
        {"addresses": {"lab.example.org": ["::1"]}},
    ],
)
def test_invalid_namespace_record(th_env, namespace_record, fields):
    env, _ = th_env
    record, _ = namespace_record
    with pytest.raises(ActionFailed) as failure:
        records.write({**record, **fields}, env)
    assert failure.value.problems[0].code == "invalid-record"


def test_make_record_uses_first_word_of_ssh_connection(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    built = records.make_record(
        record["definition"],
        pid=record["pid"],
        executable=Path(record["executable"]),
        interface=record["interface"],
        pid_file=Path(record["pid_file"]),
        log=Path(record["log"]),
        user="alice",
        client="lab",
        env={**env, "SSH_CONNECTION": "192.0.2.1 12345 192.0.2.2 22"},
    )
    assert built["requested_by"] == {
        "user": "alice",
        "client": "lab",
        "ssh_client": "192.0.2.1",
    }


@pytest.mark.parametrize("subdir", ["", "tunnels"])
def test_symlinked_directory_refused(th_env, tunnel, subdir):
    env, home = th_env
    record, _ = tunnel
    state = paths.state_dir(env)
    path = state / subdir
    paths.private_dir(path.parent)
    target = paths.private_dir(home / "other")
    path.symlink_to(target, target_is_directory=True)
    for action, args in (
        (records.read, ("campus", env)),
        (records.write, (record, env)),
        (records.remove, ("campus", env)),
        (records.list, (env,)),
    ):
        with pytest.raises(ActionFailed, match="is a symlink"):
            action(*args)
    assert list(target.iterdir()) == []


def test_symlinked_record_refused(th_env, tunnel):
    env, home = th_env
    record, _ = tunnel
    path = records.write(record, env)
    target = home / "kept.json"
    path.rename(target)
    path.symlink_to(target)
    content = target.read_bytes()
    for action, args in (
        (records.read, ("campus", env)),
        (records.write, (record, env)),
        (records.remove, ("campus", env)),
    ):
        with pytest.raises(ActionFailed, match="symlink"):
            action(*args)
    assert records.list(env) == []
    assert path.is_symlink()
    assert target.read_bytes() == content
    assert list(path.parent.iterdir()) == [path]


def test_list_returns_records_by_name_and_skips_other_files(th_env, tunnel):
    env, _ = th_env
    record, _ = tunnel
    path = records.write(
        {**record, "name": "store", "definition": {"name": "store"}}, env
    )
    records.write(record, env)
    path.with_name("other.log").write_text("ignored", encoding="utf-8")
    path.with_name("invalid.json").write_text("{}", encoding="utf-8")
    path.with_name("malformed.json").write_text("{", encoding="utf-8")
    assert [item["name"] for item in records.list(env)] == ["campus", "store"]


@pytest.mark.parametrize("value", ["0", "-1", "12a", ""])
def test_pid_from_file_refuses_invalid_values(th_env, value):
    _, home = th_env
    path = home / "campus.pid"
    path.write_text(value, encoding="ascii")
    with pytest.raises(ActionFailed, match="Expected a positive PID"):
        records.pid_from_file(path)


def test_pid_from_file_reads_positive_value(th_env):
    _, home = th_env
    path = home / "campus.pid"
    path.write_text("420\n", encoding="ascii")
    assert records.pid_from_file(path) == 420
