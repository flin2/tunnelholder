"""Shared failures reported by TunnelHolder commands."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Problem:
    code: str
    message: str
    fix: str | None = None


class TunnelHolderError(Exception):
    """A failure with one or more problems in reporting order.

    `data` is a failed command's completed report, which the JSON envelope carries.
    """

    exit_code = 1

    def __init__(
        self,
        problems: Problem | Iterable[Problem],
        *,
        data: Mapping[str, Any] | None = None,
    ) -> None:
        self.problems = (
            (problems,) if isinstance(problems, Problem) else tuple(problems)
        )
        if not self.problems:
            raise ValueError("a TunnelHolder error requires at least one problem")
        self.data = None if data is None else dict(data)
        super().__init__(self.problems[0].message)


class ActionFailed(TunnelHolderError):
    exit_code = 1


class Unhealthy(TunnelHolderError):
    exit_code = 1


class ConfigError(TunnelHolderError):
    exit_code = 2


class TestIsolation(TunnelHolderError):
    exit_code = 86
