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
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal, NotRequired, TypedDict

from .. import paths
from ..errors import ActionFailed, Problem
from ..names import name_problems


class Requester(TypedDict):
    user: str
    client: str
    ssh_client: str | None


class HelperIdentity(TypedDict):
    pid: int
    pid_start: str


class TunnelRecord(TypedDict):
    record: Literal[1, 2, 3]
    interface_version: Literal[1, 2, 3]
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
    mode: Literal["system", "namespace"]
    helper: HelperIdentity | None
    addresses: dict[str, builtins.list[str]] | None
    request: NotRequired[str | None]


_RECORD_VERSION = 3
_SYSTEM_FIELDS = {"mode": "system", "helper": None, "addresses": None}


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


def _check_record(value: object, path: Path, *, version: int = _RECORD_VERSION) -> None:
    fields = TunnelRecord.__required_keys__
    if version == _RECORD_VERSION:
        fields = fields | {"request"}
    if not isinstance(value, dict):
        raise _invalid(path, "unexpected fields")
    for key in ("record", "interface_version"):
        if type(value.get(key)) is not int or value[key] != version:
            raise _invalid(path, f"unknown {key} version")
    if value.keys() != fields:
        raise _invalid(path, "unexpected fields")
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
    if version == _RECORD_VERSION:
        request = value["request"]
        if value["definition"].get("kind") == "openvpn":
            if not isinstance(request, str) or not re.fullmatch(
                r"[0-9a-f]{24}", request
            ):
                raise _invalid(path, "invalid request ID")
        elif request is not None:
            raise _invalid(path, "invalid request ID")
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
    mode = value["mode"]
    if mode == "namespace":
        _check_namespace_fields(value, path)
    elif (
        mode != "system"
        or value["helper"] is not None
        or value["addresses"] is not None
    ):
        raise _invalid(path, "invalid mode, helper or addresses")


def _check_namespace_fields(value: dict, path: Path) -> None:
    helper = value["helper"]
    if (
        not isinstance(helper, dict)
        or helper.keys() != HelperIdentity.__required_keys__
        or type(helper["pid"]) is not int
        or helper["pid"] <= 0
        or not isinstance(helper["pid_start"], str)
        or not re.fullmatch(r"[0-9]+", helper["pid_start"])
    ):
        raise _invalid(path, "invalid helper")
    addresses = value["addresses"]
    hosts = value["definition"].get("hosts")
    if (
        not isinstance(addresses, dict)
        or not isinstance(hosts, builtins.list)
        or any(not isinstance(host, str) for host in hosts)
        or addresses.keys() != set(hosts)
    ):
        raise _invalid(path, "invalid addresses")
    for resolved in addresses.values():
        if not isinstance(resolved, builtins.list) or any(
            not isinstance(address, str) for address in resolved
        ):
            raise _invalid(path, "invalid addresses")
        try:
            for address in resolved:
                IPv4Address(address)
        except AddressValueError as error:
            raise _invalid(path, "invalid IPv4 address") from error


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
    version = value.get("record") if isinstance(value, dict) else None
    if type(version) is int and version in (1, 2):
        if version == 1:
            if value.keys() != TunnelRecord.__required_keys__ - _SYSTEM_FIELDS.keys():
                raise _invalid(path, "unexpected fields")
            value.update(_SYSTEM_FIELDS)
        _check_record(value, path, version=version)
    else:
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


def _process_stat(process_fd: int) -> tuple[str, bytes]:
    # Start at the final ')' because comm can contain spaces and parentheses.
    _, closing, tail = _read_process(process_fd, "stat").rpartition(b")")
    fields = tail.split()
    if not closing or len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("invalid process stat")
    return fields[19].decode("ascii"), fields[0]


def _start_time(process_fd: int) -> str:
    return _process_stat(process_fd)[0]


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
    mode: Literal["system", "namespace"] = "system",
    helper: HelperIdentity | None = None,
    addresses: dict[str, builtins.list[str]] | None = None,
    request: str | None = None,
    env: Mapping[str, str] = os.environ,
) -> TunnelRecord:
    """Build a version 3 record from the sent definition and observed process."""
    if type(pid) is not int or pid <= 0:
        raise ActionFailed(Problem("process-id", "Expected a positive process ID."))
    process = paths.proc_root(env) / str(pid)
    try:
        fd = _open_process(process)
        try:
            pid_start = _start_time(fd)
            if mode == "namespace":
                executable_path = os.readlink("exe", dir_fd=fd)
            else:
                executable_path = str(executable.resolve(strict=True))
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
        "record": _RECORD_VERSION,
        "interface_version": _RECORD_VERSION,
        "name": definition["name"],
        "definition": definition,
        "pid": pid,
        "pid_start": pid_start,
        "executable": executable_path,
        "interface": interface,
        "pid_file": str(pid_file),
        "log": str(log),
        "started": datetime.now(UTC).isoformat(),
        "requested_by": {
            "user": user,
            "client": client,
            "ssh_client": connection[0] if connection else None,
        },
        "mode": mode,
        "helper": helper,
        "addresses": addresses,
        "request": request,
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


def _openvpn_identity_matches(
    fd: int, argv: builtins.list[str], record: TunnelRecord
) -> bool:
    args = argv[1:]
    if not (
        _option_matches(args, "--writepid", record["pid_file"])
        and _option_matches(args, "--dev", record["interface"])
    ):
        return False
    executable = record["executable"]
    try:
        target = os.readlink("exe", dir_fd=fd)
    except PermissionError:
        return (
            record["mode"] == "system"
            and os.fstat(fd).st_uid == 0
            and argv[0] == executable
            and _read_process(fd, "comm").removesuffix(b"\n") == b"openvpn"
        )
    return target in (executable, executable + " (deleted)")


def _identity_matches(fd: int, process: Path, record: TunnelRecord) -> bool:
    cmdline = _read_process(fd, "cmdline")
    argv = os.fsdecode(cmdline).removesuffix("\0").split("\0")
    if record["definition"].get("kind") == "openvpn":
        return _openvpn_identity_matches(fd, argv, record)
    args = argv[1:]
    if not _option_matches(args, "--pid-file", record["pid_file"]):
        return False
    if record["mode"] == "namespace":
        target = os.readlink("exe", dir_fd=fd)
        return target in (
            record["executable"],
            record["executable"] + " (deleted)",
        ) and ("--script-tun" in args)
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
    return executable_matches and _option_matches(
        args, "--interface", record["interface"]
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
        except OSError as error:
            # Namespace OpenConnect runs as the holder user and is visible to them.
            if error.errno == errno.EPERM and record["mode"] == "namespace":
                return Match("gone")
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
        # A zombie retains its start time but no longer has a command line.
        current, state = _process_stat(fd)
        if current != start or (
            state == b"Z" and record["definition"].get("kind") == "openvpn"
        ):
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


def helper_state(
    record: TunnelRecord, env: Mapping[str, str] = os.environ
) -> Literal["running", "gone"] | None:
    """Check the helper's process ID and start time."""
    if record["mode"] == "system":
        return None
    helper = record["helper"]
    if helper is None:
        return "gone"
    process = paths.proc_root(env) / str(helper["pid"])
    try:
        fd = _open_process(process)
        try:
            return "running" if _start_time(fd) == helper["pid_start"] else "gone"
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return "gone"
