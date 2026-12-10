import shutil
import stat
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.ssh.render import INCLUDE_LINE, render

INCLUDE = INCLUDE_LINE.encode("ascii")
USER_CONFIG = b"# User settings\nHost *\n    User alice"


@pytest.fixture
def example_config(run_th):
    result = run_th("config", "init")
    assert result.returncode == 0, result.stderr


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def _snapshot(home):
    entries = {}
    for path in home.rglob("*"):
        info = path.lstat()
        if path.is_symlink():
            contents = path.readlink()
        elif path.is_file():
            contents = path.read_bytes()
        else:
            contents = None
        entries[path.relative_to(home)] = (info.st_mode, info.st_mtime_ns, contents)
    return entries


def _backups(config):
    return sorted((config.parent / "tunnelholder").glob("config-backup-*"))


def test_install_in_fresh_home(th_env, run_th, example_config):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    control = paths.ssh_control_dir(env)
    assert not config.parent.exists()
    shown = run_th("ssh", "show")
    assert shown.returncode == 0, shown.stderr

    result = run_th("ssh", "install")

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert config.read_bytes() == INCLUDE + b"\n"
    assert generated.read_bytes() == shown.stdout.encode()
    assert not _backups(config)
    assert _mode(config) == _mode(generated) == 0o600
    assert all(
        _mode(directory) == 0o700
        for directory in (config.parent, generated.parent, control.parent, control)
    )


@pytest.mark.parametrize(
    "original",
    [
        USER_CONFIG + b"\n",
        USER_CONFIG,
        b"\n\n" + USER_CONFIG,
        b"\r\n# Comment with a non-UTF-8 byte \xff\r\nHost *\r\n    User alice",
    ],
)
def test_install_and_remove_round_trip(th_env, run_th, example_config, original):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    control = paths.ssh_control_dir(env)
    config.parent.mkdir(mode=0o755)
    config.write_bytes(original)
    config.chmod(0o640)
    first_newline = b"\r\n" if b"\r\n" in original else b"\n"

    result = run_th("ssh", "install")
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert config.read_bytes() == INCLUDE + first_newline + original
    (backup,) = _backups(config)
    assert backup.read_bytes() == original
    assert _mode(backup) == _mode(config) == 0o640
    assert _mode(config.parent) == 0o700

    before = _snapshot(home)
    second = run_th("ssh", "install")
    assert second.returncode == 0, second.stderr
    assert second.stdout == ""
    assert "already current" in second.stderr
    after = _snapshot(home)
    call_log = Path("calls.jsonl")
    assert after.pop(call_log) != before.pop(call_log)
    assert after == before

    known_hosts = control.parent / "known_hosts_vm"
    known_hosts.write_bytes(b"pinned host key\n")
    removed = run_th("ssh", "remove")
    assert removed.returncode == 0, removed.stderr
    assert removed.stdout == ""
    assert str(control.parent) in removed.stderr
    assert config.read_bytes() == original
    assert _mode(config) == 0o640
    assert not generated.exists()
    assert control.is_dir()
    assert known_hosts.read_bytes() == b"pinned host key\n"
    (remove_backup,) = set(_backups(config)) - {backup}
    assert remove_backup.read_bytes() == INCLUDE + first_newline + original
    assert _mode(remove_backup) == 0o640

    before = _snapshot(home)
    again = run_th("ssh", "remove")
    assert (again.returncode, again.stdout, again.stderr) == (
        0,
        "",
        "nothing to remove\n",
    )
    assert _snapshot(home) == before


@pytest.mark.parametrize("prefix", [b"", INCLUDE + b"\n"])
def test_moves_include_first_and_preserves_other_lines(
    th_env, run_th, example_config, prefix
):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    config.parent.mkdir()
    indented = b"    " + INCLUDE + b"\n"
    user_lines = USER_CONFIG + b"\n" + indented
    original = prefix + user_lines + INCLUDE
    config.write_bytes(original)

    result = run_th("ssh", "install")

    assert result.returncode == 0, result.stderr
    assert config.read_bytes() == INCLUDE + b"\n" + user_lines
    (backup,) = _backups(config)
    assert backup.read_bytes() == original


def test_remove_all_exact_copies_without_package_config(th_env, run_th):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    config.parent.mkdir()
    config.write_bytes(INCLUDE + b"\n# User setting\n" + INCLUDE + b"\r\n" + INCLUDE)

    result = run_th("ssh", "remove")

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert config.read_bytes() == b"# User setting\n"


@pytest.mark.parametrize("existing", [False, True])
def test_install_dry_run(th_env, run_th, example_config, existing):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    if existing:
        config.parent.mkdir()
        config.write_bytes(USER_CONFIG)
        generated.parent.mkdir()
        generated.write_bytes(b"# Old rendering\n")
    before = _snapshot(home)

    result = run_th("ssh", "install", "--dry-run")

    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    for path in (config, generated):
        assert f"--- {path}\n+++ {path}\n@@ " in result.stdout
    assert f"+{INCLUDE_LINE}\n" in result.stdout
    assert ("-# Old rendering\n" in result.stdout) == existing
    assert ("\\ No newline at end of file\n" in result.stdout) == existing
    assert _snapshot(home) == before


@pytest.mark.parametrize("dangling", [False, True])
def test_symlinked_config_is_never_edited(th_env, run_th, example_config, dangling):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    control = paths.ssh_control_dir(env)
    config.parent.mkdir()
    target = home / "ssh-config-target"
    if not dangling:
        target.write_bytes(USER_CONFIG)
    config.symlink_to(target)
    shown = run_th("ssh", "show")
    assert shown.returncode == 0, shown.stderr
    before = _snapshot(home)

    preview = run_th("ssh", "install", "--dry-run")
    assert preview.returncode == 0, preview.stderr
    assert preview.stdout.startswith(f"--- {generated}\n+++ {generated}\n")
    assert preview.stdout.count("\n+++ ") == 1
    assert f"warning: {config} is a symlink" in preview.stderr
    assert INCLUDE_LINE in preview.stderr.splitlines()
    assert _snapshot(home) == before

    result = run_th("ssh", "install")
    assert result.returncode == 1
    assert result.stdout == ""
    assert f"error: {config} is a symlink" in result.stderr
    assert "Add this line at the top of the file it points to:" in result.stderr
    assert INCLUDE_LINE in result.stderr.splitlines()
    assert config.readlink() == target
    assert target.exists() != dangling
    assert dangling or target.read_bytes() == USER_CONFIG
    assert generated.read_bytes() == shown.stdout.encode()
    assert _mode(generated) == 0o600
    assert all(
        _mode(directory) == 0o700
        for directory in (config.parent, generated.parent, control.parent, control)
    )
    assert not _backups(config)

    removed = run_th("ssh", "remove")
    assert removed.returncode == 0, removed.stderr
    assert f"Removed {generated}." in removed.stderr
    assert not generated.exists()
    assert config.readlink() == target
    assert dangling or target.read_bytes() == USER_CONFIG


def test_symlinked_config_works_once_the_line_is_added(th_env, run_th, example_config):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    config.parent.mkdir()
    target = home / "dotfiles" / "ssh-config"
    target.parent.mkdir()
    target.write_bytes(USER_CONFIG)
    config.symlink_to(target)
    first = run_th("ssh", "install")
    assert first.returncode == 1
    assert INCLUDE_LINE in first.stderr.splitlines()

    edited = b"# Added by hand\n" + INCLUDE + b"\n" + USER_CONFIG
    target.write_bytes(edited)
    installed = run_th("ssh", "install")

    assert installed.returncode == 0, installed.stderr
    assert installed.stdout == ""
    assert "symlink" not in installed.stderr
    assert config.readlink() == target
    assert target.read_bytes() == edited
    assert not _backups(config)
    cluster = next(
        alias
        for alias in render(load_config(paths.config_path(env), env), env)
        if alias.name == "cluster"
    )
    resolved = subprocess.run(
        [shutil.which("ssh"), "-G", "-F", str(config), "cluster"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert resolved.returncode == 0, resolved.stderr
    lines = resolved.stdout.splitlines()
    assert "hostname login.example.edu" in lines
    assert f"controlpath {cluster.socket_path}" in lines

    removed = run_th("ssh", "remove")
    assert removed.returncode == 1
    assert removed.stdout == ""
    assert f"Removed {generated}." in removed.stderr
    assert f"error: {config} is a symlink" in removed.stderr
    assert "Remove this line from the file it points to:" in removed.stderr
    assert INCLUDE_LINE in removed.stderr.splitlines()
    assert not generated.exists()
    assert config.readlink() == target
    assert target.read_bytes() == edited
    assert not _backups(config)


@pytest.mark.parametrize("command", [("install",), ("install", "--dry-run")])
def test_symlinked_ssh_directory_is_named(th_env, run_th, example_config, command):
    env, home = th_env
    config = paths.ssh_config_path(env)
    target = home / "dotfiles-ssh"
    target.mkdir(mode=0o700)
    config.parent.symlink_to(target, target_is_directory=True)
    before = _snapshot(home)

    result = run_th("ssh", *command)

    assert result.returncode == 1
    assert result.stdout == ""
    assert (
        f"error: {config.parent} is a symlink; it must be a directory owned by "
        "the current user." in result.stderr
    )
    assert _snapshot(home) == before


def test_backup_uses_suffix_when_timestamp_exists(th_env, run_th, example_config):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    config.parent.mkdir()
    config.write_bytes(USER_CONFIG)
    (config.parent / "tunnelholder").mkdir()
    start = datetime.now()
    occupied = {
        config.parent
        / "tunnelholder"
        / f"config-backup-{start + timedelta(seconds=offset):%Y%m%d%H%M%S}"
        for offset in range(-1, 20)
    }
    for path in occupied:
        path.write_bytes(b"earlier backup")

    result = run_th("ssh", "install")

    assert result.returncode == 0, result.stderr
    (backup,) = set(_backups(config)) - occupied
    assert backup.suffix == ".1"
    assert backup.with_suffix("") in occupied
    assert backup.read_bytes() == USER_CONFIG
    assert all(path.read_bytes() == b"earlier backup" for path in occupied)


def test_install_updates_only_changed_rendering(th_env, run_th, example_config):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    config_info = config.stat()
    intended = generated.read_bytes()

    before = _snapshot(home)
    current = run_th("ssh", "install", "--dry-run")
    assert current.returncode == 0, current.stderr
    assert current.stdout == ""
    assert "already current" in current.stderr
    assert _snapshot(home) == before

    generated.write_bytes(b"# Stale rendering\n")
    before = _snapshot(home)
    preview = run_th("ssh", "install", "--dry-run")
    assert preview.returncode == 0, preview.stderr
    assert preview.stdout.startswith(f"--- {generated}\n+++ {generated}\n")
    assert preview.stdout.count("\n+++ ") == 1
    assert _snapshot(home) == before

    updated = run_th("ssh", "install")
    assert updated.returncode == 0, updated.stderr
    assert updated.stdout == ""
    assert generated.read_bytes() == intended
    assert _mode(generated) == 0o600
    assert config.read_bytes() == INCLUDE + b"\n"
    assert config.stat().st_mtime_ns == config_info.st_mtime_ns
    assert not _backups(config)


def test_user_include_wildcard_still_resolves(th_env, run_th, example_config):
    env, _ = th_env
    config = paths.ssh_config_path(env)
    config.parent.mkdir(mode=0o700)
    # An absolute pattern keeps the evaluation inside the test home.
    config.write_bytes(f"Include {config.parent}/config.*\n".encode())
    (config.parent / "config.work").write_bytes(b"Host work\n    User alice\n")
    ssh = shutil.which("ssh")

    def resolves_work():
        result = subprocess.run(
            [ssh, "-G", "-F", str(config), "work"], env=env, capture_output=True
        )
        assert result.returncode == 0, result.stderr
        assert b"user alice" in result.stdout.splitlines()

    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    resolves_work()
    removed = run_th("ssh", "remove")
    assert removed.returncode == 0, removed.stderr
    resolves_work()
    assert len(_backups(config)) == 2


def test_symlinked_config_d(th_env, run_th, example_config):
    env, home = th_env
    config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    config.parent.mkdir(mode=0o700)
    config.write_bytes(USER_CONFIG)
    target = home / "ssh-snippets"
    target.mkdir(mode=0o755)
    generated.parent.symlink_to(target, target_is_directory=True)

    before = _snapshot(home)
    empty = run_th("ssh", "remove")
    assert (empty.returncode, empty.stdout, empty.stderr) == (
        0,
        "",
        "nothing to remove\n",
    )
    preview = run_th("ssh", "install", "--dry-run")
    assert preview.returncode == 0, preview.stderr
    assert f"--- {generated}\n+++ {generated}\n" in preview.stdout
    assert _snapshot(home) == before

    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    assert generated.parent.is_symlink()
    assert _mode(target) == 0o700
    assert _mode(target / generated.name) == 0o600

    removed = run_th("ssh", "remove")
    assert removed.returncode == 0, removed.stderr
    assert config.read_bytes() == USER_CONFIG
    assert generated.parent.is_symlink()
    assert not (target / generated.name).exists()


def test_dry_run_reports_mode_change(th_env, run_th, example_config):
    env, home = th_env
    generated = paths.ssh_include_path(env)
    installed = run_th("ssh", "install")
    assert installed.returncode == 0, installed.stderr
    generated.chmod(0o644)
    before = _snapshot(home)

    preview = run_th("ssh", "install", "--dry-run")

    assert preview.returncode == 0, preview.stderr
    assert preview.stdout == ""
    assert preview.stderr == f"Would set mode 600 on {generated}.\n"
    assert _snapshot(home) == before
