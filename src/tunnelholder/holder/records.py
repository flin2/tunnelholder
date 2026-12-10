"""Store tunnel records and check the identities of their processes."""

import builtins
import errno
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal, TypedDict

from .. import paths
from ..errors import ActionFailed, Problem
from ..names import name_problems


class Requester(TypedDict):
    user: str
    client: str
    ssh_client: str | None


class TunnelRecord(TypedDict):
    record: Literal[1]
    interface_version: Literal[1]
    name: str
    definition: dict[str, Any]
    pid: int
    pid_start: str
    executable: str
    interface: str
    pid_file: str
    log: str
    started: str
    requested_by: Requester


@dataclass(frozen=True)
class Match:
    """Process state with the record path to inspect on a mismatch."""

    state: Literal["running", "gone", "mismatch"]
    path: Path | None = None


def _directory(env: Mapping[str, str], *, create: bool = False) -> Path | None:
    state = paths.state_dir(env)
    directory = state / "tunnels"
    for path in (state, directory):
        if not create:
            try:
                path.lstat()
            except FileNotFoundError:
                return None
            except OSError as error:
                raise _io_error(path, error) from error
        paths.private_dir(path)
    return directory


def _check_name(name: str) -> None:
    problems = name_problems("tunnel", name)
    if problems:
        raise ActionFailed(Problem("record-name", problems[0]))


def _invalid(path: Path, reason: str) -> ActionFailed:
    return ActionFailed(Problem("invalid-record", f"Tunnel record {path}: {reason}."))


def _io_error(path: Path, error: OSError) -> ActionFailed:
    reason = error.strerror or str(error)
    return ActionFailed(
        Problem("record-io", f"Cannot access tunnel record {path}: {reason}.")
    )


def _check_record(value: object, path: Path) -> None:
    if not isinstance(value, dict) or value.keys() != TunnelRecord.__required_keys__:
        raise _invalid(path, "unexpected fields")
    for key in ("record", "interface_version"):
        if type(value[key]) is not int or value[key] != 1:
            raise _invalid(path, f"unknown {key} version")
    for key in (
        "name",
        "pid_start",
        "executable",
        "interface",
        "pid_file",
        "log",
        "started",
    ):
        if not isinstance(value[key], str) or not value[key] or "\0" in value[key]:
            raise _invalid(path, f"invalid {key}")
    if value["name"] != path.stem or not isinstance(value["definition"], dict):
        raise _invalid(path, "invalid name or definition")
    if (
        type(value["pid"]) is not int
        or value["pid"] <= 0
        or not re.fullmatch(r"[0-9]+", value["pid_start"])
    ):
        raise _invalid(path, "invalid process ID or start time")
    if not Path(value["executable"]).is_absolute():
        raise _invalid(path, "expected an absolute executable path")
    try:
        if datetime.fromisoformat(value["started"]).utcoffset() != timedelta(0):
            raise ValueError
    except ValueError as error:
        raise _invalid(path, "expected an ISO 8601 start time in UTC") from error
    requester = value["requested_by"]
    if (
        not isinstance(requester, dict)
        or requester.keys() != Requester.__required_keys__
        or not isinstance(requester["user"], str)
        or not isinstance(requester["client"], str)
        or not isinstance(requester["ssh_client"], (str, type(None)))
    ):
        raise _invalid(path, "invalid requester")


def _require_regular_file(path: Path, info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise _invalid(path, "expected a regular file without symlinks")


def _check_existing(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    _require_regular_file(path, info)


def _read(path: Path) -> TunnelRecord | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as stream:
            _require_regular_file(path, os.fstat(stream.fileno()))
            value = json.load(stream)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise _invalid(path, "is a symlink") from error
        raise _io_error(path, error) from error
    except (ValueError, RecursionError) as error:
        raise _invalid(path, "invalid JSON") from error
    _check_record(value, path)
    return value


def read(name: str, env: Mapping[str, str] = os.environ) -> TunnelRecord | None:
    """Read the named record if present."""
    _check_name(name)
    directory = _directory(env)
    return None if directory is None else _read(directory / f"{name}.json")


def write(record: TunnelRecord, env: Mapping[str, str] = os.environ) -> Path:
    """Atomically store the record with mode 600 and return its path."""
    name = record["name"]
    _check_name(name)
    directory = _directory(env, create=True)
    assert directory is not None
    path = directory / f"{name}.json"
    _check_record(record, path)
    temporary = None
    try:
        with NamedTemporaryFile(
            dir=directory, prefix=".record-", mode="w", encoding="utf-8", delete=False
        ) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            json.dump(record, stream, allow_nan=False)
            stream.write("\n")
        _check_existing(path)
        temporary.replace(path)
    except OSError as error:
        raise _io_error(path, error) from error
    except (ValueError, TypeError, RecursionError) as error:
        raise _invalid(path, "record is not JSON serializable") from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path


def remove(name: str, env: Mapping[str, str] = os.environ) -> None:
    """Remove the named record if present."""
    _check_name(name)
    directory = _directory(env)
    if directory is not None:
        path = directory / f"{name}.json"
        try:
            _check_existing(path)
            path.unlink(missing_ok=True)
        except OSError as error:
            raise _io_error(path, error) from error


def list(env: Mapping[str, str] = os.environ) -> builtins.list[TunnelRecord]:
    """Return valid tunnel records in name order."""
    directory = _directory(env)
    found = []
    if directory is None:
        return found
    for path in sorted(directory.glob("*.json"), key=lambda path: path.stem):
        if name_problems("tunnel", path.stem):
            continue
        try:
            record = _read(path)
        except ActionFailed as error:
            if error.problems[0].code != "invalid-record":
                raise
            continue
        if record is not None:
            found.append(record)
    return found


def pid_from_file(path: Path) -> int:
    """Read a positive decimal process ID from a PID file."""
    try:
        value = path.read_text(encoding="ascii").strip()
        if re.fullmatch(r"[1-9][0-9]*", value):
            return int(value)
    except (OSError, ValueError) as error:
        raise ActionFailed(
            Problem("pid-file", f"Cannot read a PID from {path}.")
        ) from error
    raise ActionFailed(Problem("pid-file", f"Expected a positive PID in {path}."))


def _open_process(process: Path) -> int:
    return os.open(process, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def _read_process(process_fd: int, name: str) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=process_fd)
    with os.fdopen(fd, "rb") as stream:
        return stream.read()


def _start_time(process_fd: int) -> str:
    # Start at the final ')' because comm can contain spaces and parentheses.
    _, closing, tail = _read_process(process_fd, "stat").rpartition(b")")
    fields = tail.split()
    if not closing or len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("invalid process stat")
    return fields[19].decode("ascii")


def make_record(
    definition: dict[str, Any],
    *,
    pid: int,
    executable: Path,
    interface: str,
    pid_file: Path,
    log: Path,
    user: str,
    client: str,
    env: Mapping[str, str] = os.environ,
) -> TunnelRecord:
    """Build a version 1 record from the sent definition and observed process."""
    if type(pid) is not int or pid <= 0:
        raise ActionFailed(Problem("process-id", "Expected a positive process ID."))
    process = paths.proc_root(env) / str(pid)
    try:
        executable = executable.resolve(strict=True)
        fd = _open_process(process)
        try:
            pid_start = _start_time(fd)
        finally:
            os.close(fd)
    except (OSError, ValueError, RuntimeError) as error:
        raise ActionFailed(
            Problem(
                "process-identity", f"Cannot record the identity of PID {pid}: {error}."
            )
        ) from error
    connection = env.get("SSH_CONNECTION", "").split(maxsplit=1)
    return {
        "record": 1,
        "interface_version": 1,
        "name": definition["name"],
        "definition": definition,
        "pid": pid,
        "pid_start": pid_start,
        "executable": str(executable),
        "interface": interface,
        "pid_file": str(pid_file),
        "log": str(log),
        "started": datetime.now(UTC).isoformat(),
        "requested_by": {
            "user": user,
            "client": client,
            "ssh_client": connection[0] if connection else None,
        },
    }


def _option_matches(argv: builtins.list[str], flag: str, expected: str) -> bool:
    values = []
    for i, argument in enumerate(argv):
        option, equals, value = argument.partition("=")
        if option == flag:
            if not equals:
                value = argv[i + 1] if i + 1 < len(argv) else None
            values.append(value)
    return values == [expected]


def _identity_matches(fd: int, process: Path, record: TunnelRecord) -> bool:
    cmdline = _read_process(fd, "cmdline")
    argv = os.fsdecode(cmdline).removesuffix("\0").split("\0")
    try:
        target = os.readlink("exe", dir_fd=fd)
    except PermissionError:
        executable_matches = (
            os.fstat(fd).st_uid == 0
            and argv[0] == record["executable"]
            and _read_process(fd, "comm").removesuffix(b"\n") == b"openconnect"
        )
    else:
        # Linux marks a replaced executable, as after an upgrade, with this suffix.
        executable_matches = target == record["executable"] + " (deleted)" or (
            str((process / target).resolve(strict=True)) == record["executable"]
        )
    return (
        executable_matches
        and _option_matches(argv[1:], "--interface", record["interface"])
        and _option_matches(argv[1:], "--pid-file", record["pid_file"])
    )


def match(record: TunnelRecord, env: Mapping[str, str] = os.environ) -> Match:
    """Compare the process to the record and locate any mismatch."""
    mismatch = Match(
        "mismatch", paths.state_dir(env) / "tunnels" / f"{record['name']}.json"
    )
    pid = record["pid"]
    if type(pid) is not int or pid <= 0:
        return mismatch
    process = paths.proc_root(env) / str(pid)
    try:
        fd = _open_process(process)
    except (FileNotFoundError, ProcessLookupError):
        # A procfs mounted with hidepid hides other users' live processes.
        if paths.test_enabled(env):
            return Match("gone")
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return Match("gone")
        except OSError:
            pass
        return mismatch
    except OSError:
        return mismatch
    try:
        start = record["pid_start"]
        if _start_time(fd) != start:
            return Match("gone")
        try:
            identity_matches = _identity_matches(fd, process, record)
        except (OSError, ValueError, RuntimeError):
            identity_matches = False
        if _start_time(fd) != start:
            return Match("gone")
        return Match("running") if identity_matches else mismatch
    except ProcessLookupError:
        return Match("gone")
    except (OSError, ValueError, RuntimeError):
        # Distinguish a vanished process from unreadable process data.
        try:
            if not os.path.samestat(process.lstat(), os.fstat(fd)):
                return Match("gone")
        except (FileNotFoundError, ProcessLookupError):
            return Match("gone")
        except OSError:
            pass
        return mismatch
    finally:
        os.close(fd)
