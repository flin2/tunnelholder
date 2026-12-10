import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from tunnelholder import paths
from tunnelholder.config import load_config
from tunnelholder.ssh.render import INCLUDE_LINE, render_text

PASSPHRASE = "disposable-test-passphrase"


def _configure(th_env, *, agent=None, config_extra="", ssh_extra=""):
    env, _ = th_env
    config_path = paths.config_path(env)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    ssh_options = f'[ssh]\nidentity_agent = "{agent}"\n' if agent is not None else ""
    config_path.write_text(
        f"""[destination.cluster]
host = "cluster.example.edu"
key = "research"

[key.research]
file = "~/.ssh/research"

{ssh_options}
{config_extra}""",
        encoding="utf-8",
    )
    include = paths.ssh_include_path(env)
    include.parent.mkdir(parents=True, exist_ok=True)
    include.write_text(
        render_text(load_config(config_path, env), env), encoding="utf-8"
    )
    paths.ssh_config_path(env).write_text(
        INCLUDE_LINE + "\n" + ssh_extra, encoding="utf-8"
    )


def _run_local(env, *args):
    return subprocess.run(
        args, env=env, input="", capture_output=True, text=True, check=True, timeout=5
    ).stdout


def _ssh_add(env, socket, *args, input=""):
    # Without a controlling terminal, ssh-add reads a lock password from input.
    return subprocess.run(
        ["ssh-add", *args],
        env={**env, "SSH_AUTH_SOCK": str(socket), "SSH_ASKPASS_REQUIRE": "never"},
        input=input,
        capture_output=True,
        text=True,
        timeout=5,
        start_new_session=True,
    )


@contextmanager
def _agent_at(socket, env):
    with subprocess.Popen(
        [shutil.which("ssh-agent"), "-D", "-a", socket],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            deadline = time.monotonic() + 5
            while not socket.is_socket():
                if agent.poll() is not None:
                    pytest.fail(agent.communicate()[1].decode())
                if time.monotonic() >= deadline:
                    pytest.fail("ssh-agent did not open its test socket")
                time.sleep(0.01)
            yield agent
        finally:
            if agent.poll() is None:
                agent.terminate()
                try:
                    agent.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    agent.kill()


@pytest.fixture
def key_agent(th_env):
    env, home = th_env
    programs = {
        name: shutil.which(name) for name in ("ssh-add", "ssh-keygen", "ssh-agent")
    }
    for name, program in programs.items():
        assert program is not None, f"{name} is required for the SSH key tests"
        if name != "ssh-agent":
            (home / "bin" / name).symlink_to(program)
    socket = home / "agent.sock"
    _configure(th_env, agent=socket)
    key = home / ".ssh/research"
    _run_local(env, "ssh-keygen", "-q", "-t", "ed25519", "-N", PASSPHRASE, "-f", key)
    with _agent_at(socket, env) as agent:
        yield socket, agent


def _unlock(run_th, *args):
    result = run_th("key", "unlock", *args, tty=True, input=PASSPHRASE + "\n")
    assert result.returncode == 0, result.stdout
    assert "Enter passphrase" in result.stdout
    return result.stdout


def _status(run_th, *args):
    result = run_th("key", "status", *args, input="")
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_default_unlock_and_targeted_lock(th_env, run_th, key_agent):
    env, home = th_env
    socket, _ = key_agent
    public_key = home / ".ssh/research.pub"
    fingerprint = _run_local(env, "ssh-keygen", "-E", "sha256", "-lf", public_key)
    status = _status(run_th)
    assert str(socket) in status
    assert fingerprint.split()[1] in status
    assert "Not loaded." in status

    other = home / ".ssh/other"
    _run_local(env, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
    agent_env = {**env, "SSH_AUTH_SOCK": str(socket)}
    _run_local(agent_env, "ssh-add", "-t", "1m", other)
    assert "authorized for 7d" in _unlock(run_th)
    assert "Loaded." in _status(run_th)

    result = run_th("key", "lock", input="")
    assert result.returncode == 0, result.stderr
    assert "locked." in result.stdout
    assert "Not loaded." in _status(run_th)
    other_fp = _run_local(
        env, "ssh-keygen", "-E", "sha256", "-lf", other.with_suffix(".pub")
    ).split()[1]
    identities = _run_local(agent_env, "ssh-add", "-E", "sha256", "-l")
    assert [line.split()[1] for line in identities.splitlines()] == [other_fp]
    result = run_th("key", "lock", input="")
    assert result.returncode == 0, result.stderr
    assert "was not loaded." in result.stdout


def test_lock_removes_the_certificate(th_env, run_th, key_agent):
    env, home = th_env
    socket, _ = key_agent
    ca = home / ".ssh/ca"
    _run_local(env, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ca)
    _run_local(
        env, "ssh-keygen", "-q", "-s", ca, "-I", "research", "-n", "alice",
        home / ".ssh/research.pub",
    )  # fmt: skip
    assert "Certificate added" in _unlock(run_th, "research", "1m")
    result = run_th("key", "lock", input="")
    assert result.returncode == 0, result.stderr
    assert "no identities" in _ssh_add(env, socket, "-l").stdout


def test_locked_agent_lists_no_identities(th_env, run_th, key_agent):
    env, _ = th_env
    socket, _ = key_agent
    _unlock(run_th, "research", "1m")
    assert _ssh_add(env, socket, "-x", input="lock\nlock\n").returncode == 0
    status = _status(run_th)
    assert "Not loaded." in status
    assert "an agent locked with ssh-add -x lists none" in status
    result = run_th("key", "lock", input="")
    assert result.returncode == 0, result.stderr
    assert "an agent locked with ssh-add -x lists none" in result.stdout
    assert _ssh_add(env, socket, "-X", input="lock\n").returncode == 0
    assert "Loaded." in _status(run_th)


def test_agent_enforces_expiry(run_th, key_agent):
    _unlock(run_th, "research", "2s")
    assert "Loaded." in _status(run_th)
    time.sleep(2.1)
    assert "Not loaded." in _status(run_th)


def test_unlock_needs_a_terminal(run_th, key_agent):
    result = run_th("key", "unlock", "research", "1h", input="")
    assert result.returncode == 2
    assert "th key status" in result.stderr
    assert "Not loaded." in _status(run_th)


@pytest.mark.parametrize(
    "duration", ["0", "0s", "0h0m", "forever", "-1d", "7days", "24856d"]
)
def test_invalid_lifetime(run_th, key_agent, duration):
    result = run_th("key", "unlock", "--", "research", duration, tty=True)
    assert result.returncode == 2
    assert "Invalid key lifetime" in result.stdout


def test_missing_key(th_env, run_th, key_agent):
    _, home = th_env
    (home / ".ssh/research.pub").unlink()
    result = run_th("key", "status", input="")
    assert result.returncode == 1
    assert "research.pub" in result.stderr
    (home / ".ssh/research").unlink()
    result = run_th("key", "unlock", tty=True)
    assert result.returncode == 1
    assert "Key file is unavailable" in result.stdout


def test_unlock_needs_the_public_half(th_env, run_th, key_agent):
    env, home = th_env
    socket, _ = key_agent
    (home / ".ssh/research.pub").unlink()
    result = run_th("key", "unlock", tty=True, input=PASSPHRASE + "\n")
    assert result.returncode == 1
    assert "Key file is unavailable" in result.stdout
    assert "research.pub" in result.stdout
    assert "no identities" in _ssh_add(env, socket, "-l").stdout


def test_stopped_agent(run_th, key_agent):
    _, agent = key_agent
    assert "Not loaded." in _status(run_th)
    agent.terminate()
    agent.wait(timeout=5)
    result = run_th("key", "status", input="")
    assert result.returncode == 1
    assert "unavailable" in result.stderr


def test_agent_that_cannot_answer(th_env, run_th, key_agent):
    _, home = th_env
    silent_socket = home / "silent.sock"
    _configure(th_env, agent=silent_socket)
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
        listener.bind(str(silent_socket))
        listener.listen()
        listener.settimeout(5)
        status = pool.submit(run_th, "key", "status", input="")
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(5)
            assert connection.recv(5)
        result = status.result(timeout=5)
    assert result.returncode == 1
    assert "Cannot query agent" in result.stderr


def test_missing_configured_agent_never_falls_back(th_env, run_th, key_agent):
    env, home = th_env
    socket, _ = key_agent
    env["SSH_AUTH_SOCK"] = str(socket)
    missing = home / "missing.sock"
    _configure(th_env, agent=missing)
    result = run_th("key", "status", input="")
    assert result.returncode == 1
    assert str(missing) in result.stderr


def test_disabled_agent(th_env, run_th, key_agent):
    env, _ = th_env
    socket, _ = key_agent
    env["SSH_AUTH_SOCK"] = str(socket)
    _configure(th_env, agent="none")
    result = run_th("key", "status", input="")
    assert result.returncode == 2
    assert "IdentityAgent none" in result.stderr


def test_no_agent_in_the_environment(th_env, run_th, key_agent):
    env, _ = th_env
    env.pop("SSH_AUTH_SOCK", None)
    _configure(th_env)
    result = run_th("key", "status", input="")
    assert result.returncode == 1
    assert "SSH_AUTH_SOCK" in result.stderr


@pytest.mark.parametrize(
    "agent", [None, "SSH_AUTH_SOCK", "$TEST_AGENT", "${TEST_AGENT}"]
)
def test_effective_agent_expansion(th_env, run_th, key_agent, agent):
    env, home = th_env
    socket, _ = key_agent
    env["SSH_AUTH_SOCK"] = (
        str(socket) if agent in (None, "SSH_AUTH_SOCK") else str(home / "missing.sock")
    )
    env["TEST_AGENT"] = str(socket)
    ssh_extra = "" if agent is None else f"Host cluster\n    IdentityAgent {agent}\n"
    _configure(th_env, ssh_extra=ssh_extra)
    assert str(socket) in _status(run_th)


def test_dollar_inside_an_agent_path_is_literal(th_env, run_th, key_agent):
    env, home = th_env
    literal, expanded = home / "agent-$LABEL.sock", home / "agent-lab.sock"
    env["LABEL"] = "lab"
    _configure(th_env, agent=literal)
    with _agent_at(literal, env), _agent_at(expanded, env):
        _unlock(run_th, "research", "1m")
        assert _ssh_add(env, literal, "-l").returncode == 0
        assert "no identities" in _ssh_add(env, expanded, "-l").stdout


def test_first_destination_and_rendered_alias(th_env, run_th, key_agent, calls):
    _, home = th_env
    socket, _ = key_agent
    config = """
[holder.office]
kind = "ssh"
ssh = "office.example.edu"

[destination.campus]
host = "campus.example.edu"
key = "research"
routes = ["office", "direct"]
"""
    ssh = f"""Host campus-office
    IdentityAgent {socket}
Host *
    IdentityAgent {home / "missing.sock"}
"""
    _configure(th_env, config_extra=config, ssh_extra=ssh)
    assert str(socket) in _status(run_th)
    assert [call["args"][-2:] for call in calls()] == [["-G", "campus-office"]]


def test_renewal_requires_passphrase_and_updates_lifetime(run_th, key_agent):
    _unlock(run_th, "research", "1h")
    renewed = _unlock(run_th, "research", "2h")
    assert (
        "Lifetime set to 7200 seconds" in renewed
        or "Lifetime set to 02:00:00" in renewed
    )


def test_key_name_required_with_two_keys(th_env, run_th, key_agent):
    socket, _ = key_agent
    _configure(
        th_env, agent=socket, config_extra='[key.other]\nfile = "~/.ssh/other"\n'
    )
    result = run_th("key", "status", input="")
    assert result.returncode == 2
    assert "Specify the name" in result.stderr
    result = run_th("key", "status", "other", input="")
    assert result.returncode == 2
    assert "No destination uses key" in result.stderr
