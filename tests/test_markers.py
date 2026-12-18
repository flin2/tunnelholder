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


@pytest.mark.parametrize(
    "version,openssl,ip,reason",
    [
        ("", "yes", "yes", "set TUNNELHOLDER_TEST_OPENVPN to run real OpenVPN tests"),
        (
            "2.5.11",
            "yes",
            "yes",
            "TUNNELHOLDER_TEST_OPENVPN is not OpenVPN 2.6 or newer",
        ),
        ("2.6.14", "no", "yes", "openssl is not on PATH"),
        ("2.6.14", "yes", "no", "ip is not in /usr/sbin or /sbin"),
        ("2.6.14", "yes", "yes", None),
        ("2.10", "yes", "yes", None),
    ],
)
def test_openvpn_marker_gating(pytester, monkeypatch, version, openssl, ip, reason):
    tests_dir = Path(__file__).resolve().parent
    pytester.makefile(
        ".toml", pyproject=(tests_dir.parent / "pyproject.toml").read_text()
    )
    pytester.makeconftest(
        (tests_dir / "conftest.py").read_text()
        + """
from types import SimpleNamespace
from tunnelholder.tunnel import netns

def capability(env):
    return {"available": True, "reason": None, "detail": None}

netns.capability = capability
sys = SimpleNamespace(platform="linux")

original_which = shutil.which

def which(tool, *args, **kwargs):
    if tool == "ip" and kwargs.get("path") == "/usr/sbin:/sbin":
        return "/usr/sbin/ip" if os.environ["MARKER_TEST_IP"] == "yes" else None
    return original_which(tool, *args, **kwargs)

shutil.which = which
"""
    )
    marked_tests = pytester.makepyfile(
        """
        import pytest

        @pytest.mark.netns
        @pytest.mark.openvpn
        def test_real_openvpn():
            pass
        """
    )
    bindir = pytester.mkdir("bin")
    monkeypatch.delenv("TUNNELHOLDER_TEST_OPENVPN", raising=False)
    if version:
        program = bindir / "openvpn"
        program.write_text(f"#!/bin/sh\nprintf 'OpenVPN {version} (test)\\n'\nexit 1\n")
        program.chmod(0o700)
        monkeypatch.setenv("TUNNELHOLDER_TEST_OPENVPN", str(program))
    if openssl == "yes":
        program = bindir / "openssl"
        program.touch(mode=0o700)
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("MARKER_TEST_IP", ip)

    result = pytester.runpytest_subprocess("-q", marked_tests.name)
    if reason:
        result.assert_outcomes(skipped=1)
        result.stdout.fnmatch_lines([f"SKIPPED*{reason}"])
    else:
        result.assert_outcomes(passed=1)
