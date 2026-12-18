"""Resolve TunnelHolder paths and prepare private directories."""

import math
import os
import pwd
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from threading import Lock

from .errors import ActionFailed, ConfigError, Problem, TestIsolation

_UMASK_LOCK = Lock()

# The longest socket path that binds: the size of sun_path less its terminating NUL.
SOCKET_PATH_MAX = 103 if sys.platform == "darwin" else 107


def _home(env: Mapping[str, str]) -> Path:
    if "HOME" in env:
        return Path(env["HOME"])
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def _xdg_path(env: Mapping[str, str], variable: str) -> Path | None:
    path = Path(env.get(variable, ""))
    return path if path.is_absolute() else None


def config_path(env: Mapping[str, str] = os.environ) -> Path:
    """Return the configuration file path."""
    override = env.get("TUNNELHOLDER_CONFIG")
    if override:
        return Path(override).absolute()
    base = _xdg_path(env, "XDG_CONFIG_HOME") or _home(env) / ".config"
    return base / "tunnelholder" / "config.toml"


def state_dir(env: Mapping[str, str] = os.environ) -> Path:
    """Return the state directory."""
    base = _xdg_path(env, "XDG_STATE_HOME") or _home(env) / ".local" / "state"
    return base / "tunnelholder"


def runtime_dir(env: Mapping[str, str] = os.environ) -> Path:
    """Return the runtime directory, using the cache if its base is missing."""
    base = _xdg_path(env, "XDG_RUNTIME_DIR") or Path("/run/user") / str(os.getuid())
    if not base.is_dir():
        base = _xdg_path(env, "XDG_CACHE_HOME") or _home(env) / ".cache"
    return base / "tunnelholder"


def ssh_config_path(env: Mapping[str, str] = os.environ) -> Path:
    """Return the user's SSH configuration file path."""
    return _home(env) / ".ssh" / "config"


def ssh_include_path(env: Mapping[str, str] = os.environ) -> Path:
    """Return the generated SSH configuration file path."""
    return _home(env) / ".ssh" / "config.d" / "tunnelholder.conf"


def ssh_control_dir(env: Mapping[str, str] = os.environ) -> Path:
    """Return the directory for SSH control sockets."""
    return _home(env) / ".ssh" / "tunnelholder" / "cm"


def control_socket_bytes(socket: str | os.PathLike[str]) -> int:
    """Return a control socket path's length with OpenSSH's temporary suffix."""
    return len(os.fsencode(socket)) + 17


def ssh_known_hosts_path(alias: str, env: Mapping[str, str] = os.environ) -> Path:
    """Return the known-hosts file path for a generated alias."""
    return _home(env) / ".ssh" / "tunnelholder" / f"known_hosts_{alias}"


def test_enabled(env: Mapping[str, str] = os.environ) -> bool:
    return env.get("TUNNELHOLDER_TEST") == "1"


def test_netns_real(env: Mapping[str, str] = os.environ) -> bool:
    """Return whether tests opted into real network namespaces."""
    return env.get("TUNNELHOLDER_TEST_NETNS") == "real"


def switch_env(env: Mapping[str, str] = os.environ) -> dict[str, str]:
    """Return HOME and the test switch variables, which a child must keep."""
    found = {k: v for k, v in env.items() if k.startswith("TUNNELHOLDER_TEST")}
    return {**found, "HOME": env.get("HOME", "")}


def _inside_home(path: Path, home: Path) -> Path:
    try:
        resolved = path.resolve()
        if resolved.is_relative_to(home.resolve()):
            return resolved
    except (OSError, RuntimeError, ValueError):
        pass
    raise TestIsolation(
        Problem(
            "test-isolation",
            f"Test path {str(path)!r} must resolve inside HOME {str(home)!r}.",
        )
    )


def test_start_program(env: Mapping[str, str] = os.environ) -> Path | None:
    """Find the configured start stub in the test home's bin."""
    if not test_enabled(env) or not (program := env.get("TUNNELHOLDER_TEST_START")):
        return None
    home = _home(env)
    directory = _inside_home(home / "bin", home)
    if Path(program).name == program:
        executable = directory / program
        _inside_home(executable, directory)
        if executable.is_file() and os.access(executable, os.X_OK):
            return executable
    raise ActionFailed(
        Problem("test-start", "The test start program must be in HOME/bin.")
    )


def os_release_files(env: Mapping[str, str] = os.environ) -> tuple[Path, ...]:
    """Return the os-release files to try in order, as os-release(5) gives them."""
    if test_enabled(env):
        return (_home(env) / "etc" / "os-release",)
    return (Path("/etc/os-release"), Path("/usr/lib/os-release"))


def check_test_isolation(env: Mapping[str, str] = os.environ) -> None:
    """Require a marked home and keep the command's paths within it in test mode."""
    if not test_enabled(env):
        return
    home = _home(env)
    marker = home / ".tunnelholder-test-home"
    if not env.get("HOME") or not _inside_home(marker, home).is_file():
        raise TestIsolation(
            Problem(
                "test-isolation",
                f"Test HOME must contain the marker file {str(marker)!r}.",
            )
        )
    ssh_config = ssh_config_path(env)
    for path in (
        config_path(env),
        state_dir(env),
        runtime_dir(env),
        ssh_config.parent,
        ssh_config,
        ssh_include_path(env),
        ssh_control_dir(env),
    ):
        _inside_home(path, home)
    proc_root(env)


def proc_root(env: Mapping[str, str] = os.environ) -> Path:
    """Return the process directory for the current mode."""
    if test_enabled(env) and not test_netns_real(env):
        home = _home(env)
        override = env.get("TUNNELHOLDER_TEST_PROC")
        return _inside_home(Path(override) if override else home / "proc", home)
    return Path("/proc")


def wait_limit(
    seconds: float,
    env: Mapping[str, str] = os.environ,
    *,
    variable: str = "TUNNELHOLDER_TEST_WAIT",
) -> float:
    """Use the optional test wait limit in seconds."""
    if not test_enabled(env):
        return seconds
    override = env.get(variable)
    if override is None:
        return seconds
    try:
        limit = float(override)
        if math.isfinite(limit) and limit >= 0:
            return limit
    except ValueError:
        pass
    raise ConfigError(
        Problem(
            "test-wait",
            f"{variable} must be a finite, nonnegative number of seconds.",
        )
    )


def lock_interval(seconds: float, env: Mapping[str, str] = os.environ) -> float:
    """Use the optional test interval between attempts to acquire the tunnel lock."""
    return wait_limit(seconds, env, variable="TUNNELHOLDER_TEST_LOCK_INTERVAL")


def private_dir(path: str | os.PathLike[str]) -> Path:
    """Create a private directory if missing and verify its type, owner, and mode."""
    path = Path(path)
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            with _UMASK_LOCK:
                previous_umask = os.umask(0o077)
                try:
                    path.mkdir(mode=0o700, parents=True, exist_ok=True)
                finally:
                    os.umask(previous_umask)
            info = path.lstat()
    except (OSError, ValueError) as error:
        fault = error.strerror if isinstance(error, OSError) else str(error)
        raise ActionFailed(
            Problem(
                "unsafe-directory",
                f"Cannot prepare directory {str(path)!r}: {fault or error}",
                "Check the path and whether its parent is accessible and writable.",
            )
        ) from error

    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        fault = "is a symlink"
        fix = "Move the symlink aside and create a private directory at this path."
    elif not stat.S_ISDIR(info.st_mode):
        fault = "is not a directory"
        fix = "Move the file aside and create a private directory at this path."
    elif info.st_uid != os.getuid():
        fault = f"is owned by UID {info.st_uid}, not by the current user"
        fix = "Use a directory owned by the current user."
    elif mode != 0o700:
        fault = f"has mode {mode:o}, expected 700"
        fix = "Set this directory's mode to 700."
    else:
        return path

    raise ActionFailed(Problem("unsafe-directory", f"Path {str(path)!r} {fault}", fix))
