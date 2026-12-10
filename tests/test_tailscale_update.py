import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
from importlib.resources import files

import pytest

_BASE = "https://pkgs.tailscale.com/stable/"
_OLD = "1.2.2"
_NEW = "1.2.3"


def _write_binary(path, version):
    path.write_text(f"#!/bin/sh\nprintf '%s\\n' '{version}'\n", encoding="ascii")
    path.chmod(0o755)


@pytest.fixture
def updater(th_env, state):
    if not sys.platform.startswith("linux"):
        pytest.skip("The updater runs on Linux")
    env, home = th_env
    for tool in ("jq", "tar", "sha256sum"):
        if shutil.which(tool, path=env["PATH"]) is None:
            pytest.skip(f"The updater requires {tool}")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if arch is None:
        pytest.skip(f"The updater does not support {platform.machine()}")

    root = home / "usr/local/lib/tailscale"
    previous = root / _OLD
    previous.mkdir(parents=True)
    _write_binary(previous / "tailscale", _OLD)
    _write_binary(previous / "tailscaled", _OLD)
    current = root / "current"
    current.symlink_to(_OLD)
    service = home / "etc/init.d/tailscale"
    service.parent.mkdir(parents=True)
    service.touch(mode=0o755)
    state.update(lambda data: data["services"].update(tailscale="started"))

    # Simulate the root check inside the test home.
    _write_binary(home / "bin/id", "0")
    curl = home / "curl"
    curl.mkdir()
    script = files("tunnelholder.guest").joinpath("tailscale-update")
    env = {**env, "TUNNELHOLDER_TEST_INSTALL_ROOT": str(home)}

    def invoke(version=_NEW, *, archive_name=None, checksum=None):
        name = f"tailscale_{_NEW}_{arch}.tgz"
        (curl / "stable.json").write_text(
            json.dumps(
                {
                    "TarballsVersion": version,
                    "Tarballs": {
                        arch: archive_name or f"tailscale_{version}_{arch}.tgz"
                    },
                }
            ),
            encoding="utf-8",
        )
        archive = curl / name
        binaries = f"#!/bin/sh\nprintf '%s\\n' '{_NEW}'\n".encode()
        with tarfile.open(archive, "w:gz") as tar:
            for binary in ("tailscale", "tailscaled"):
                entry = tarfile.TarInfo(f"{name.removesuffix('.tgz')}/{binary}")
                entry.size = len(binaries)
                entry.mode = 0o755
                tar.addfile(entry, io.BytesIO(binaries))
        digest = checksum or hashlib.sha256(archive.read_bytes()).hexdigest()
        (curl / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="ascii")
        return subprocess.run(
            ["/bin/sh", str(script)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    return invoke, current


def _args(calls, program):
    return [call["args"] for call in calls() if call["program"] == program]


def _assert_commands(current, version):
    """Check that the public command links reach the version's executables."""
    local = current.parents[2]
    for link, binary in (
        ("bin/tailscale", "tailscale"),
        ("sbin/tailscaled", "tailscaled"),
    ):
        assert (local / link).resolve() == (current.parent / version / binary).resolve()
        assert os.access(local / link, os.X_OK)


@pytest.mark.parametrize(
    ("field", "value", "downloads"),
    [
        ("version", "invalid-version", 1),
        ("archive_name", "other.tgz", 1),
        ("checksum", "0" * 64, 3),
    ],
)
def test_rejects_bad_download(updater, calls, field, value, downloads):
    invoke, current = updater
    result = invoke(**{field: value})
    assert result.returncode == 1, result.stdout
    assert current.readlink().as_posix() == _OLD
    assert sorted(entry.name for entry in current.parent.iterdir()) == [_OLD, "current"]
    assert not _args(calls, "rc-service")
    assert len(_args(calls, "curl")) == downloads


def test_same_version_skips_restart(updater, calls):
    invoke, current = updater
    result = invoke(_OLD)
    assert result.returncode == 0, result.stderr
    assert f"{_OLD} is already installed" in result.stdout
    assert current.readlink().as_posix() == _OLD
    assert not _args(calls, "rc-service")
    assert len(_args(calls, "curl")) == 1


def test_install_verified_version(updater, state, calls):
    invoke, current = updater
    result = invoke()
    assert result.returncode == 0, result.stderr
    assert f"Installed official Tailscale {_NEW}" in result.stdout
    assert current.readlink().as_posix() == _NEW
    _assert_commands(current, _NEW)
    assert (current / "source.sha256").is_file()
    assert state.load()["services"]["tailscale"] == "started"
    downloads = _args(calls, "curl")
    assert len(downloads) == 3
    for download in downloads:
        assert download[download.index("--proto") + 1] == "=https"
        assert download[download.index("--proto-redir") + 1] == "=https"
        assert any(arg.startswith(_BASE) for arg in download)


def test_restores_previous_version_after_failed_start(updater, state, calls):
    invoke, current = updater
    state.update(
        lambda data: data["replies"].update(
            {"rc-service tailscale start": [{"code": 1}, {}]}
        )
    )
    result = invoke()
    assert result.returncode == 1
    assert f"restored version {_OLD}" in result.stderr
    assert current.readlink().as_posix() == _OLD
    _assert_commands(current, _OLD)
    assert state.load()["services"]["tailscale"] == "started"
    assert _args(calls, "rc-service") == [
        ["tailscale", "status"],
        ["tailscale", "stop"],
        ["tailscale", "start"],
        ["tailscale", "start"],
    ]
