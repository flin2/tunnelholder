"""Write command messages and structured results."""

import json
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict

from . import __version__
from .errors import Problem


def _write(text: str) -> None:
    print(text, flush=True)


_stdout: ContextVar[Callable[[str], None]] = ContextVar("stdout", default=_write)


def note(msg: str) -> None:
    print(msg, file=sys.stderr)


def warn(msg: str) -> None:
    note(f"warning: {msg}")


def error(msg: str) -> None:
    note(f"error: {msg}")


def out(text: str) -> None:
    _stdout.get()(text)


def _deny_output(text: str) -> None:
    raise RuntimeError("out() cannot be used with --json")


@contextmanager
def command_output(json_mode: bool) -> Iterator[None]:
    """Write human output at once; refuse it while the command writes JSON."""
    token = _stdout.set(_deny_output if json_mode else _write)
    try:
        yield
    finally:
        _stdout.reset(token)


def envelope(
    command: str, exit_code: int, data: dict | None, problems: Sequence[Problem]
) -> None:
    print(
        json.dumps(
            {
                "tunnelholder": __version__,
                "command": command,
                "ok": exit_code == 0,
                "data": data or {},
                "problems": [asdict(problem) for problem in problems],
            },
            allow_nan=False,
        )
    )
