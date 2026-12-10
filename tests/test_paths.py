import errno
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from tunnelholder import paths
from tunnelholder.errors import ActionFailed


def test_absolute_xdg_bases_and_ssh_paths(tmp_path: Path) -> None:
    home = tmp_path / "alice"
    runtime = tmp_path / "run"
    runtime.mkdir()
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
    }
    assert paths.config_path(env) == tmp_path / "config/tunnelholder/config.toml"
    assert paths.state_dir(env) == tmp_path / "state/tunnelholder"
    assert paths.runtime_dir(env) == runtime / "tunnelholder"
    assert paths.ssh_config_path(env) == home / ".ssh/config"
    assert paths.ssh_include_path(env) == home / ".ssh/config.d/tunnelholder.conf"
    assert paths.ssh_control_dir(env) == home / ".ssh/tunnelholder/cm"
    assert paths.ssh_known_hosts_path("vm", env) == home / (
        ".ssh/tunnelholder/known_hosts_vm"
    )
    assert list(tmp_path.iterdir()) == [runtime]
    assert list(runtime.iterdir()) == []


@pytest.mark.parametrize("value", [None, "", "relative"])
def test_xdg_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    env = {"HOME": str(tmp_path)}
    if value is not None:
        env.update(
            XDG_CONFIG_HOME=value,
            XDG_STATE_HOME=value,
            XDG_RUNTIME_DIR=value,
            XDG_CACHE_HOME=value,
        )
    monkeypatch.chdir(tmp_path)
    (tmp_path / "relative").mkdir()
    monkeypatch.setattr(
        Path, "is_dir", lambda path: path == Path(f"/run/user/{os.getuid()}")
    )
    assert paths.config_path(env) == tmp_path / ".config/tunnelholder/config.toml"
    assert paths.state_dir(env) == tmp_path / ".local/state/tunnelholder"
    assert paths.runtime_dir(env) == Path(f"/run/user/{os.getuid()}/tunnelholder")
    monkeypatch.setattr(Path, "is_dir", lambda path: False)
    assert paths.runtime_dir(env) == tmp_path / ".cache/tunnelholder"


@pytest.mark.parametrize("override", ["custom.toml", "alternative/custom.toml", ""])
def test_config_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, override: str
) -> None:
    monkeypatch.chdir(tmp_path)
    env = {"XDG_CONFIG_HOME": str(tmp_path / "config"), "TUNNELHOLDER_CONFIG": override}
    expected = tmp_path / (override or "config/tunnelholder/config.toml")
    assert paths.config_path(env) == expected
    if override:
        env["TUNNELHOLDER_CONFIG"] = str(expected)
        assert paths.config_path(env) == expected


def test_missing_runtime_base_uses_cache(tmp_path: Path) -> None:
    env = {
        "HOME": str(tmp_path / "alice"),
        "XDG_RUNTIME_DIR": str(tmp_path / "missing-runtime"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
    }
    assert paths.runtime_dir(env) == tmp_path / "cache/tunnelholder"
    assert list(tmp_path.iterdir()) == []


def test_home_falls_back_only_when_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lookup(uid: int) -> SimpleNamespace:
        assert uid == os.getuid()
        return SimpleNamespace(pw_dir=str(tmp_path))

    monkeypatch.setattr(paths.pwd, "getpwuid", lookup)
    assert paths.ssh_config_path({}) == tmp_path / ".ssh/config"
    assert paths.ssh_config_path({"HOME": ""}) == Path(".ssh/config")
    assert paths.ssh_config_path({"HOME": "relative"}) == Path("relative/.ssh/config")
    monkeypatch.setenv("HOME", str(tmp_path / "alice"))
    assert paths.ssh_config_path() == tmp_path / "alice/.ssh/config"


def test_private_dir_creates_parents_and_restores_umask(tmp_path: Path) -> None:
    path = tmp_path / "state" / "tunnelholder"
    previous = os.umask(0)
    try:
        assert paths.private_dir(path) == path
        assert os.umask(0) == 0
    finally:
        os.umask(previous)
    for directory in (path.parent, path):
        assert stat.S_IMODE(directory.lstat().st_mode) == 0o700
    info = path.lstat()
    assert paths.private_dir(path) == path
    assert path.lstat() == info


@pytest.mark.parametrize(
    ("kind", "fault"),
    [
        ("symlink", "is a symlink"),
        ("dangling-symlink", "is a symlink"),
        ("public", "has mode 755"),
        ("special-bits", "has mode 1700"),
        ("file", "is not a directory"),
        ("foreign", "is owned by UID"),
    ],
)
def test_private_dir_refuses_unsafe_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, fault: str
) -> None:
    path = tmp_path / "tunnelholder"
    if kind in {"symlink", "dangling-symlink"}:
        target = tmp_path / "target"
        if kind == "symlink":
            target.mkdir(mode=0o700)
        path.symlink_to(target, target_is_directory=True)
    elif kind == "file":
        path.write_text("unchanged")
    else:
        path.mkdir()
        path.chmod({"public": 0o755, "special-bits": 0o1700, "foreign": 0o700}[kind])
    info = path.lstat()

    if kind == "foreign":
        monkeypatch.setattr(paths.os, "getuid", lambda: info.st_uid + 1)
    with pytest.raises(ActionFailed) as caught:
        paths.private_dir(path)
    assert caught.value.exit_code == 1
    assert str(path) in str(caught.value)
    assert fault in str(caught.value)
    (problem,) = caught.value.problems
    assert problem.code == "unsafe-directory"
    assert problem.fix
    assert path.lstat() == info


def test_private_dir_restores_umask_after_mkdir_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "tunnelholder"

    def denied(directory: Path, **kwargs: object) -> None:
        assert directory == path
        assert os.umask(0o077) == 0o077
        raise PermissionError(errno.EACCES, "Permission denied", str(directory))

    monkeypatch.setattr(Path, "mkdir", denied)
    previous = os.umask(0o022)
    try:
        with pytest.raises(ActionFailed) as caught:
            paths.private_dir(path)
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(previous)
    assert caught.value.exit_code == 1
    assert str(path) in str(caught.value)
    assert "Permission denied" in str(caught.value)
    assert caught.value.problems[0].fix
    assert not path.exists()
