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


@pytest.mark.parametrize(
    "platform,outcome,reason",
    [
        ("darwin", {"skipped": 2}, "namespace mode needs Linux"),
        (
            "linux",
            {"skipped": 2},
            "namespace capability test failed: tun-denied (test)",
        ),
        ("linux", {"passed": 2}, None),
    ],
)
def test_netns_marker_gating(pytester, monkeypatch, platform, outcome, reason):
    tests_dir = Path(__file__).resolve().parent
    pytester.makefile(
        ".toml", pyproject=(tests_dir.parent / "pyproject.toml").read_text()
    )
    pytester.makeconftest(
        (tests_dir / "conftest.py").read_text()
        + """
from types import SimpleNamespace
from tunnelholder.tunnel import netns

sys = SimpleNamespace(platform=os.environ["MARKER_TEST_PLATFORM"])
calls = 0

def capability(env):
    global calls
    calls += 1
    assert calls == 1
    assert not paths.test_enabled(env)
    assert sys.platform == "linux"
    return {
        "available": os.environ["MARKER_TEST_AVAILABLE"] == "yes",
        "reason": "tun-denied",
        "detail": "test",
    }

netns.capability = capability
"""
    )
    marked_tests = pytester.makepyfile(
        """
        import pytest

        @pytest.mark.netns
        @pytest.mark.parametrize("case", [1, 2])
        def test_namespace(case):
            pass
        """
    )
    monkeypatch.setenv("TUNNELHOLDER_TEST", "1")
    monkeypatch.setenv("MARKER_TEST_PLATFORM", platform)
    monkeypatch.setenv("MARKER_TEST_AVAILABLE", "yes" if reason is None else "no")
    result = pytester.runpytest_subprocess("-q", marked_tests.name)
    result.assert_outcomes(**outcome)
    if reason:
        result.stdout.fnmatch_lines([f"SKIPPED*{reason}"])
