from dataclasses import FrozenInstanceError, asdict

import pytest

from tunnelholder.errors import (
    ActionFailed,
    ConfigError,
    Problem,
    TunnelHolderError,
    Unhealthy,
)


def test_problem_envelope() -> None:
    problem = Problem("unsafe-directory", "The directory has unsafe permissions")
    assert asdict(problem) == {
        "code": "unsafe-directory",
        "message": "The directory has unsafe permissions",
        "fix": None,
    }
    with pytest.raises(FrozenInstanceError):
        problem.fix = "Use mode 700"


@pytest.mark.parametrize(
    ("error_type", "exit_code"), [(ActionFailed, 1), (Unhealthy, 1), (ConfigError, 2)]
)
def test_error_problems(error_type: type[TunnelHolderError], exit_code: int) -> None:
    problems = [Problem("first", "First message"), Problem("second", "Second message")]
    error = error_type(problems)
    assert error.problems == tuple(problems)
    assert str(error) == "First message"
    assert error.exit_code == exit_code


def test_error_requires_a_problem() -> None:
    with pytest.raises(ValueError, match="requires at least one problem"):
        ActionFailed([])
