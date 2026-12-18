import errno
import io
import json
import os
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from fcntl import LOCK_EX, LOCK_UN, flock
from pathlib import Path
from threading import Barrier

import pytest

from tunnelholder.tunnel import vpn_hosts

_TOKEN = "a" * 32
_OTHER_TOKEN = "b" * 32
_OWNER = vpn_hosts.owner(1000, "th-test", 41, "500")
_OTHER_OWNER = vpn_hosts.owner(1001, "th-other", 42, "510")
_SOURCE = Path(vpn_hosts.__file__).read_text(encoding="utf-8")


def _invoke(path, operation, *arguments, body=""):
    return subprocess.run(
        [sys.executable, "-I", "-S", "-c", _SOURCE, operation, str(path), *arguments],
        input=body,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def _publish(path, payload, token=_TOKEN, owner=_OWNER):
    return _invoke(path, "publish", token, owner, body=json.dumps(payload))


@pytest.mark.parametrize("first", ["disconnect", "remove"])
def test_overlapping_launches_preserve_each_others_rows(tmp_path, first):
    path = tmp_path / "hosts"
    original = b"127.0.0.1 localhost\n192.0.2.5 original\t# \xff\r\n"
    path.write_bytes(original)
    path.chmod(0o640)
    inode = path.stat().st_ino
    ready = Barrier(3)

    def publish(token, owner, name, addresses):
        ready.wait(timeout=5)
        return _publish(path, {name: addresses}, token, owner)

    with ThreadPoolExecutor(max_workers=2) as workers, path.open("rb") as locked:
        flock(locked, LOCK_EX)
        first_write = workers.submit(
            publish, _TOKEN, _OWNER, "Dev.Example.", ["10.2.3.4", "10.2.3.5"]
        )
        second_write = workers.submit(
            publish, _OTHER_TOKEN, _OTHER_OWNER, "build", ["172.20.1.2"]
        )
        ready.wait(timeout=5)
        flock(locked, LOCK_UN)
        for future in (first_write, second_write):
            result = future.result(timeout=5)
            assert result.returncode == 0, result.stderr

    assert vpn_hosts.entries(path) == {
        "dev.example": (_TOKEN, _OWNER),
        "build": (_OTHER_TOKEN, _OTHER_OWNER),
    }
    contents = path.read_bytes()
    assert contents.startswith(original)
    assert contents.count(b"\tDev.Example.\t") == 2
    assert contents.count(b"\tbuild\t") == 1

    removal = ("disconnect", _TOKEN)
    other_removal = ("remove", _OTHER_OWNER)
    if first == "remove":
        removal, other_removal = other_removal, removal
    assert _invoke(path, *removal).returncode == 0
    assert vpn_hosts.present(path, _OWNER) == (first == "remove")
    assert vpn_hosts.present(path, _OTHER_OWNER) == (first == "disconnect")
    unchanged = path.read_bytes()
    mtime = path.stat().st_mtime_ns
    assert _invoke(path, *removal).returncode == 0
    assert path.read_bytes() == unchanged
    assert path.stat().st_mtime_ns == mtime
    assert _invoke(path, *other_removal).returncode == 0
    assert path.read_bytes() == original
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert path.stat().st_ino == inode
    assert list(tmp_path.iterdir()) == [path]


def test_previous_launch_cannot_remove_mapping_for_reused_interface(tmp_path):
    path = tmp_path / "hosts"
    original = b"# Owner-maintained file with no final newline\xff"
    path.write_bytes(original)
    next_owner = vpn_hosts.owner(1000, "th-test", 41, "999")
    assert _publish(path, {"storage.example": ["172.20.1.1"]}).returncode == 0
    assert path.read_bytes().endswith(original)
    assert _invoke(path, "disconnect", _TOKEN).returncode == 0
    assert path.read_bytes() == original
    assert (
        _publish(
            path, {"storage.example": ["172.20.1.2"]}, _OTHER_TOKEN, next_owner
        ).returncode
        == 0
    )

    assert _invoke(path, "disconnect", _TOKEN).returncode == 0
    assert _invoke(path, "remove", _OWNER).returncode == 0
    assert vpn_hosts.entries(path) == {"storage.example": (_OTHER_TOKEN, next_owner)}
    assert _invoke(path, "remove", next_owner).returncode == 0
    assert path.read_bytes() == original


@pytest.mark.parametrize("address", [b"192.0.2.15", b"2001:db8::15"])
def test_administrator_alias_conflict_prevents_whole_publish(tmp_path, address):
    path = tmp_path / "hosts"
    original = address + b"\tprimary\tLab.Example. # unrelated content \xff\n"
    path.write_bytes(original)
    result = _publish(
        path, {"build.example": ["10.2.3.4"], "lab.example": ["10.2.3.5"]}
    )
    assert result.returncode == 1
    assert "already uses a requested name" in result.stderr
    assert "Lab.Example" not in result.stderr
    assert path.read_bytes() == original
    assert vpn_hosts.entries(path) == {}


def test_remove_keeps_comment_and_other_tools_tag(tmp_path):
    path = tmp_path / "hosts"
    marker = f"tunnelholder-vpn-dns {_TOKEN} {_OWNER}".encode()
    original = (
        b"# " + marker + b"\n"
        b"192.0.2.5 original alias\t# " + marker + b"\n"
        b"192.0.2.6 another\t# vpn-slice-test AUTOCREATED\n"
        b"192.0.2.7 exterior\t# build.example\n"
    )
    path.write_bytes(original)
    assert _publish(path, {"build.example": ["10.2.3.4"]}).returncode == 0
    assert vpn_hosts.entries(path) == {"build.example": (_TOKEN, _OWNER)}
    assert _invoke(path, "remove", _OWNER).returncode == 0
    assert path.read_bytes() == original


def test_removal_preserves_preceding_newline_of_unterminated_tagged_row(tmp_path):
    path = tmp_path / "hosts"
    original = b"127.0.0.1 localhost\n"
    path.write_bytes(original)
    assert _publish(path, {"build.example": ["10.2.3.4"]}).returncode == 0
    path.write_bytes(path.read_bytes().removesuffix(b"\n"))
    assert _invoke(path, "disconnect", _TOKEN).returncode == 0
    assert path.read_bytes() == original


def test_prior_launch_identity_cannot_publish_more_rows(tmp_path):
    path = tmp_path / "hosts"
    path.write_bytes(b"")
    assert _publish(path, {"build.example": ["10.2.3.4"]}).returncode == 0
    assert (
        _publish(path, {"another.example": ["10.2.3.5"]}, owner=_OTHER_OWNER).returncode
        == 1
    )
    assert (
        _publish(path, {"another.example": ["10.2.3.5"]}, token=_OTHER_TOKEN).returncode
        == 1
    )
    assert vpn_hosts.entries(path) == {"build.example": (_TOKEN, _OWNER)}


@pytest.mark.parametrize("original", [b"127.0.0.1 localhost\n", b"127.0.0.1 localhost"])
def test_failed_publish_restores_previous_bytes(
    tmp_path, monkeypatch, capsys, original
):
    path = tmp_path / "hosts"
    path.write_bytes(original)
    write = os.pwrite

    def short_write(fd, data, offset):
        monkeypatch.setattr(os, "pwrite", write)
        return write(fd, data[:9], offset)

    monkeypatch.setattr(os, "pwrite", short_write)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"build.example": ["10.2.3.4"]}'))
    assert vpn_hosts._main(["publish", str(path), _TOKEN, _OWNER]) == 1
    assert "Could not write the hosts file" in capsys.readouterr().err
    assert path.read_bytes() == original
    assert vpn_hosts.entries(path) == {}


def test_failed_removal_retains_mappings_for_retry(tmp_path, monkeypatch, capsys):
    path = tmp_path / "hosts"
    path.write_bytes(b"127.0.0.1 localhost\n")
    assert _publish(path, {"build.example": ["10.2.3.4"]}).returncode == 0
    previous = path.read_bytes()
    sync = os.fsync

    def failed_sync(fd):
        monkeypatch.setattr(os, "fsync", sync)
        raise OSError(errno.EIO, "unavailable")

    monkeypatch.setattr(os, "fsync", failed_sync)
    assert vpn_hosts._main(["remove", str(path), _OWNER]) == 1
    assert "Could not write the hosts file" in capsys.readouterr().err
    assert path.read_bytes() == previous
    assert _invoke(path, "remove", _OWNER).returncode == 0
    assert path.read_bytes() == b"127.0.0.1 localhost\n"


@pytest.mark.parametrize(
    "body",
    [
        '{"build.example\\nwrong": ["10.2.3.4"]}',
        '{"build.example": ["127.0.0.1"]}',
        '{"build.example": ["169.254.2.3"]}',
        '{"build.example": ["224.0.0.10"]}',
        '{"build.example": ["255.255.255.255"]}',
        '{"build.example": ["::ffff:10.2.3.4"]}',
        '{"build.example": ["10.2.3.4 # secret"]}',
        '{"build.example": ["10.2.3.4"], "BUILD.Example.": ["10.2.3.5"]}',
        '{"build.example": ["10.2.3.4"], "BUILD.Example": ["10.2.3.4"]}',
        '{"build.example": ["10.2.3.4"], "build.example": ["10.2.3.5"]}',
    ],
)
def test_invalid_data_never_reaches_file(tmp_path, body):
    path = tmp_path / "hosts"
    path.write_bytes(b"127.0.0.1 localhost\n")
    result = _invoke(path, "publish", _TOKEN, _OWNER, body=body)
    assert result.returncode == 1
    assert "secret" not in result.stderr
    assert path.read_bytes() == b"127.0.0.1 localhost\n"


def test_refuses_symlink_and_fifo(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"127.0.0.1 localhost\n")
    symlink = tmp_path / "link"
    symlink.symlink_to(target)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in (symlink, fifo):
        assert _publish(path, {"build.example": ["10.2.3.4"]}).returncode == 1
    assert target.read_bytes() == b"127.0.0.1 localhost\n"
