"""Install and remove the generated SSH configuration."""

import difflib
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import datetime
from io import BytesIO
from itertools import count
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING

from .. import output, paths
from ..errors import ActionFailed, Problem
from .check import _include_check, require_ssh_healthy
from .render import INCLUDE_LINE, INCLUDE_LINES, render_text

if TYPE_CHECKING:
    from ..cli import Context

_INCLUDE = INCLUDE_LINE.encode("ascii")


def ssh_install(ctx: "Context") -> None:
    """Install the generated file and put its Include first."""
    config = paths.ssh_config_path(ctx.env)
    generated = paths.ssh_include_path(ctx.env)
    control = paths.ssh_control_dir(ctx.env)
    directories = (config.parent, generated.parent, control.parent, control)
    try:
        # A symlinked ~/.ssh/config is never edited; its owner adds the line (OP-20).
        linked = config.is_symlink()
        rendered = render_text(ctx.config, ctx.env).encode("utf-8")
        if ctx.args.dry_run:
            pending = [
                _directory_change(directory, follow=directory == generated.parent)
                for directory in directories
            ]
            before, after, _ = _config_change(config, linked)
            previous, generated_mode = _read_file(generated)
            if before != after or previous != rendered:
                _show_diff(config, before, after)
                _show_diff(generated, previous, rendered)
            else:
                if generated_mode != 0o600:
                    pending.append(f"Would set mode 600 on {generated}.")
                for change in filter(None, pending):
                    output.note(change)
                if not any(pending):
                    output.note("SSH configuration files are already current.")
            if linked and isinstance(_include_check(config), Problem):
                problem = _config_link_problem(config, removing=False)
                output.warn(problem.message)
                output.note(str(problem.fix))
            return

        directory_changed = _prepare_directory(config.parent)
        before, after, mode = _config_change(config, linked)
        for directory in directories[1:]:
            directory_changed |= _prepare_directory(
                directory, follow=directory == generated.parent
            )
        previous, generated_mode = _read_file(generated)

        if previous != rendered:
            with _staged_file(generated, rendered, 0o600) as temporary:
                temporary.replace(generated)
            output.note(f"Installed {generated}.")
        elif generated_mode != 0o600:
            generated.chmod(0o600)
            output.note(f"Set mode 600 on {generated}.")

        if before != after:
            _update_config(config, before, after, mode, control.parent)
        elif previous == rendered and generated_mode == 0o600:
            if directory_changed:
                output.note("Prepared the SSH directories.")
            else:
                output.note("SSH configuration is already current.")
    except OSError as error:
        raise _file_failure("install", error) from error
    if linked and isinstance(_include_check(config), Problem):
        raise ActionFailed(_config_link_problem(config, removing=False))
    require_ssh_healthy(ctx.config, ctx.env)


def ssh_remove(ctx: "Context") -> None:
    """Remove the generated file and its exact Include lines."""
    config = paths.ssh_config_path(ctx.env)
    generated = paths.ssh_include_path(ctx.env)
    backups = paths.ssh_control_dir(ctx.env).parent
    try:
        linked = config.is_symlink()
        before, mode = _read_file(config, follow=linked)
        after = _without_include(before or b"")
        try:
            installed_mode = generated.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            installed = False
        else:
            if not (stat.S_ISREG(installed_mode) or stat.S_ISLNK(installed_mode)):
                raise ActionFailed(
                    Problem("ssh-file-type", f"{generated} must be a regular file.")
                )
            installed = True
        if after == (before or b"") and not installed:
            output.note("nothing to remove")
            return

        _directory_mode(config.parent)
        _directory_mode(generated.parent, follow=True)
        if after != (before or b"") and not linked:
            if _directory_mode(backups) is None:
                _prepare_directory(backups)
            _update_config(config, before, after, mode, backups)
        if installed:
            generated.unlink()
            output.note(f"Removed {generated}.")
        output.note(f"Left {backups}/ in place.")
    except OSError as error:
        raise _file_failure("remove", error) from error
    if linked and after != (before or b""):
        raise ActionFailed(_config_link_problem(config, removing=True))


def _config_link_problem(path: Path, *, removing: bool) -> Problem:
    instruction = (
        "Remove this line from the file it points to:"
        if removing
        else "Add this line at the top of the file it points to:"
    )
    return Problem(
        "ssh-config-symlink",
        f"{path} is a symlink, which th ssh {'remove' if removing else 'install'} "
        "does not edit.",
        f"{instruction}\n{INCLUDE_LINE}",
    )


def _config_change(
    config: Path, linked: bool
) -> tuple[bytes | None, bytes | None, int]:
    if linked:
        return None, None, 0o600
    before, mode = _read_file(config)
    return before, _with_include(before or b""), mode


def _directory_mode(path: Path, *, follow: bool = False) -> int | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if follow and stat.S_ISLNK(info.st_mode):
        # A dangling link keeps the link's own type and is refused below.
        with suppress(FileNotFoundError):
            info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        linked = stat.S_ISLNK(info.st_mode) and not follow
        reason = "is a symlink; it must be" if linked else "must be"
        raise ActionFailed(
            Problem(
                "unsafe-directory",
                f"{path} {reason} a directory owned by the current user.",
            )
        )
    return stat.S_IMODE(info.st_mode)


def _prepare_directory(path: Path, *, follow: bool = False) -> bool:
    mode = _directory_mode(path, follow=follow)
    if mode == 0o700:
        return False
    if mode is None:
        path.mkdir(mode=0o700, exist_ok=True)
        mode = _directory_mode(path)
    if mode != 0o700:
        path.chmod(0o700)
    return True


def _directory_change(path: Path, *, follow: bool = False) -> str | None:
    mode = _directory_mode(path, follow=follow)
    if mode is None:
        return f"Would create {path} with mode 700."
    if mode != 0o700:
        return f"Would set mode 700 on {path}."
    return None


def _read_file(path: Path, *, follow: bool = False) -> tuple[bytes | None, int]:
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, 0o600
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise ActionFailed(
                Problem("ssh-file-type", f"{path} must be a regular file.")
            )
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(), stat.S_IMODE(mode)
    finally:
        os.close(fd)


def _without_include(content: bytes) -> bytes:
    return b"".join(line for line in BytesIO(content) if line not in INCLUDE_LINES)


def _with_include(content: bytes) -> bytes:
    first = BytesIO(content).readline()
    if first in INCLUDE_LINES:
        include = first
    elif first.endswith(b"\r\n"):
        include = _INCLUDE + b"\r\n"
    else:
        include = _INCLUDE + b"\n"
    return include + _without_include(content)


@contextmanager
def _staged_file(path: Path, content: bytes, mode: int) -> Iterator[Path]:
    with NamedTemporaryFile(
        dir=path.parent, prefix=".tunnelholder-", delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            stream.close()
            yield temporary
        finally:
            temporary.unlink(missing_ok=True)


def _update_config(
    path: Path, before: bytes | None, after: bytes, mode: int, backups: Path
) -> None:
    with _staged_file(path, after, mode) as temporary:
        if _read_file(path) != (before, mode):
            raise ActionFailed(
                Problem("ssh-config-changed", f"{path} changed during the command.")
            )
        if before is not None:
            backup = _backup(backups, before, mode)
            output.note(f"Saved a backup at {backup}.")
        temporary.replace(path)
    output.note(f"Updated {path}.")


def _backup(directory: Path, content: bytes, mode: int) -> Path:
    # Not beside ~/.ssh/config, where a user's Include of config.* would read it.
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    base = directory / f"config-backup-{timestamp}"
    with _staged_file(base, content, mode) as temporary:
        for index in count():
            backup = base if not index else base.with_name(f"{base.name}.{index}")
            try:
                backup.hardlink_to(temporary)
            except FileExistsError:
                continue
            return backup


def _show_diff(path: Path, before: bytes | None, after: bytes) -> None:
    if before == after:
        return
    label = os.fsencode(path)
    diff = difflib.diff_bytes(
        difflib.unified_diff,
        list(BytesIO(before or b"")),
        list(BytesIO(after)),
        label,
        label,
    )
    lines = [
        line if line.endswith(b"\n") else line + b"\n\\ No newline at end of file\n"
        for line in diff
    ]
    output.out(
        b"".join(lines).removesuffix(b"\n").decode("utf-8", errors="backslashreplace")
    )


def _file_failure(action: str, error: OSError) -> ActionFailed:
    return ActionFailed(
        Problem("ssh-file", f"Cannot {action} the SSH configuration: {error}")
    )
