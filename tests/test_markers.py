from pathlib import Path

import pytest


def test_marker_gating(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    tests_dir = Path(__file__).resolve().parent
    pyproject = tests_dir.parent / "pyproject.toml"
    pytester.makefile(".toml", pyproject=pyproject.read_text(encoding="utf-8"))
    pytester.makeconftest((tests_dir / "conftest.py").read_text(encoding="utf-8"))
    marked_tests = pytester.makepyfile(
        """
        import pytest

        @pytest.mark.lima
        def test_lima():
            pytest.fail("Lima test ran without limactl")

        @pytest.mark.live
        def test_live():
            pass
        """
    )
    monkeypatch.setenv("PATH", str(pytester.mkdir("bin")))

    default = pytester.runpytest_subprocess("-q", marked_tests.name)
    default.assert_outcomes(skipped=2)
    default.stdout.fnmatch_lines(["SKIPPED*limactl is not on PATH"])
    default.stdout.fnmatch_lines(["SKIPPED*pass --live to run live tests"])

    live = pytester.runpytest_subprocess("-q", "--live", marked_tests.name)
    live.assert_outcomes(passed=1, skipped=1)
    live.stdout.fnmatch_lines(["SKIPPED*limactl is not on PATH"])
