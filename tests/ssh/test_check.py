import shlex

import pytest

from tunnelholder import paths, run
from tunnelholder.config import load_config
from tunnelholder.ssh.check import ssh_problems
from tunnelholder.ssh.render import INCLUDE_LINE, render


@pytest.fixture
def example_config(th_env, run_th):
    env, _ = th_env
    result = run_th("config", "init")
    assert result.returncode == 0, result.stderr
    return paths.config_path(env)


@pytest.fixture
def linked_home(th_env):
    # Reach the home through a symlink, as macOS reaches /tmp through /private/tmp.
    env, home = th_env
    link = home.with_name(home.name[:-1] + "_")
    link.symlink_to(home, target_is_directory=True)
    env["HOME"] = str(link)
    yield link
    link.unlink()


@pytest.fixture
def installed(th_env, run_th, example_config):
    env, _ = th_env
    result = run_th("ssh", "install")
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    return paths.ssh_config_path(env)


def _append(path, text):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(text)


def test_clean_install_passes_in_render_order(
    th_env, run_th, installed, example_config
):
    env, _ = th_env
    installed.write_bytes(f"  # User settings\r\n\r\n{INCLUDE_LINE}\r\n".encode())
    aliases = render(load_config(example_config, env), env)

    result = run_th("ssh", "check")

    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    include, generated, *checks = result.stdout.splitlines()
    assert f"{installed}:3" in include
    assert str(paths.ssh_include_path(env)) in generated
    assert [line.split()[1] for line in checks] == [alias.name for alias in aliases]


@pytest.mark.parametrize("override", [None, "ProxyJump wrong", "ProxyCommand other"])
def test_checks_installed_relay_alias(th_env, run_th, example_config, override):
    env, _ = th_env
    text = example_config.read_text(encoding="utf-8")
    example_config.write_text(
        text.replace("[holder.office]", '[holder.office]\nvpn_mode = "namespace"'),
        encoding="utf-8",
    )
    result = run_th("ssh", "install")
    assert result.returncode == 0, result.stderr
    if override is None:
        result = run_th("ssh", "check")
        assert result.returncode == 0, result.stderr
        assert "cluster-office" in result.stdout
        return

    include = shlex.quote(str(paths.ssh_include_path(env)))
    paths.ssh_config_path(env).write_text(
        f"Host cluster-office\n    {override}\nHost *\n    Include {include}\n",
        encoding="utf-8",
    )
    result = run_th("ssh", "check")
    assert result.returncode == 1
    option = override.split()[0].lower()
    assert f"cluster-office: {option} expected" in result.stderr
    problems = ssh_problems(load_config(example_config, env), env)
    assert any(
        p.code == "ssh-option" and p.message.startswith(f"cluster-office: {option} ")
        for p in problems
    )


@pytest.mark.parametrize("add_keys", ["", "    AddKeysToAgent yes\n"])
def test_extra_identity_fails_only_keyed_aliases(run_th, installed, add_keys):
    _append(installed, f"Host *\n    IdentityFile ~/.ssh/other\n{add_keys}")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    failures = [
        line for line in result.stderr.splitlines() if line.startswith("error: ")
    ]
    assert len(failures) == 3
    for alias in ("cluster", "cluster-vm", "cluster-office"):
        assert any(
            f"{alias}: identityfile expected" in line
            and f"{installed}:3" in line
            and "~/.ssh/other" in line
            for line in failures
        )
    assert [line.split()[1] for line in result.stdout.splitlines()[2:]] == [
        "vm",
        "office-vm",
        "store-vm",
    ]


@pytest.mark.parametrize("home", ["direct", "linked"])
def test_included_duplicate_host_names_the_file_and_line(request, run_th, home):
    if home == "linked":
        request.getfixturevalue("linked_home")
    installed = request.getfixturevalue("installed")
    directory = installed.parent / "included files"
    directory.mkdir()
    duplicate = directory / "10.conf"
    duplicate.write_text('# User options\nhOsT="CLUSTER" *.example.org !cluster-vm\n')
    _append(installed, 'Include="included files/*.conf"\n')

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert f"cluster: duplicate Host stanza at {duplicate}:2." in result.stderr
    assert "Remove that stanza or rename its host." in result.stderr
    assert "cluster-vm: duplicate" not in result.stderr


def test_identity_locations_follow_include_and_host_blocks(run_th, installed):
    child = installed.parent / "identities.conf"
    child.write_text(
        "    IdentityFile ~/.ssh/inner\n"
        "Host cluster-office\n"
        "    IdentityFile ~/.ssh/excluded\n",
        encoding="utf-8",
    )
    _append(
        installed,
        f'Host clus* !cluster-office\n    Include "{child}"\n'
        "    IdentityFile ~/.ssh/outer\n",
    )

    result = run_th("ssh", "check")

    assert result.returncode == 1
    failures = [
        line for line in result.stderr.splitlines() if ": identityfile expected" in line
    ]
    assert len(failures) == 2
    for line in failures:
        assert f"{child}:1" in line
        assert f"{installed}:4" in line
        assert f"{child}:3" not in line


def test_disabled_agent_fails_without_a_configured_agent(run_th, installed):
    _append(installed, "Host *\n    IdentityAgent none\n")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert (
        "cluster: identityagent expected an enabled agent, got ['none']"
        in result.stderr
    )
    assert f"{installed}:3" in result.stderr
    assert "ok   vm has" in result.stdout


def test_unset_agent_variable_fails_keyed_aliases(run_th, installed):
    _append(installed, "Host *\n    IdentityAgent $WORK_AGENT\n")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert (
        "cluster: identityagent expected an enabled agent, got ['$WORK_AGENT']"
        in result.stderr
    )
    assert f"{installed}:3" in result.stderr
    assert "ok   vm has" in result.stdout


def test_certificate_file_fails_keyed_aliases(run_th, installed):
    (installed.parent / "id_work-cert.pub").write_text("placeholder\n")
    _append(installed, "Host *\n    CertificateFile ~/.ssh/id_work-cert.pub\n")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert "cluster: certificatefile expected [], got" in result.stderr
    assert f"{installed}:3" in result.stderr
    assert "ok   vm has" in result.stdout


def test_identity_file_none_passes_check_and_install(run_th, installed):
    _append(installed, "Host *\n    IdentityFile none\n")

    check = run_th("ssh", "check")
    install = run_th("ssh", "install")

    assert check.returncode == 0, check.stderr
    assert install.returncode == 0, install.stderr


def test_host_patterns_match_the_lowercased_alias(run_th, installed):
    _append(
        installed,
        "Host CLUS*\n    IdentityFile ~/.ssh/upper\n"
        "Host clus*\n    IdentityFile ~/.ssh/lower\n",
    )

    result = run_th("ssh", "check")

    assert result.returncode == 1
    failures = [
        line for line in result.stderr.splitlines() if "cluster: identityfile" in line
    ]
    assert len(failures) == 1
    assert f"{installed}:5" in failures[0]
    assert f"{installed}:3" not in failures[0]


def test_older_identity_spelling_names_its_line(run_th, installed):
    _append(installed, "Host *\n    IdentityFile2 ~/.ssh/old\n")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert any(
        "cluster: identityfile expected" in line
        and f"{installed}:3" in line
        and "~/.ssh/old" in line
        for line in result.stderr.splitlines()
    )


def test_include_moved_below_host_leaves_aliases_missing(run_th, installed):
    installed.write_text(
        f"# User settings\nHost unrelated.example.org\n{INCLUDE_LINE}\n"
    )

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert f"{installed}:2 must start with" in result.stderr
    assert "Run th ssh install." in result.stderr
    assert (
        result.stderr.count("cluster: missing from the effective SSH configuration")
        == 1
    )
    assert "cluster: identityfile" not in result.stderr


def test_rendering_drift_is_reported_alongside_effective_differences(
    th_env, run_th, installed
):
    env, _ = th_env
    generated = paths.ssh_include_path(env)
    _append(generated, "# Local edit\n")
    _append(installed, "Host *\n    PubkeyAuthentication no\n")

    result = run_th("ssh", "check")

    assert result.returncode == 1
    assert f"{generated} differs from the current rendering" in result.stderr
    assert "cluster: pubkeyauthentication expected" in result.stderr
    assert f"{installed}:3" in result.stderr


def test_reinstall_checks_new_socket(th_env, run_th, installed, example_config):
    env, _ = th_env

    def effective_socket():
        command, _ = run.ssh_command(["-G", "--", "cluster"], env)
        result = run.run(command, env=env, timeout=5)
        return next(
            line.removeprefix("controlpath ")
            for line in result.stdout.splitlines()
            if line.startswith("controlpath ")
        )

    before = effective_socket()
    text = example_config.read_text(encoding="utf-8")
    example_config.write_text(text.replace('user = "alice"', 'user = "guest"', 1))

    result = run_th("ssh", "install")

    assert result.returncode == 0, result.stderr
    after = effective_socket()
    cluster = next(
        alias
        for alias in render(load_config(example_config, env), env)
        if alias.name == "cluster"
    )
    assert before != after == str(cluster.socket_path)
    assert run_th("ssh", "check").returncode == 0


def test_install_writes_then_reports_identity_conflict(th_env, run_th, example_config):
    env, _ = th_env
    user_config = paths.ssh_config_path(env)
    user_config.parent.mkdir()
    original = "Host *\n    IdentityFile ~/.ssh/other\n"
    user_config.write_text(original)

    result = run_th("ssh", "install")

    assert result.returncode == 1
    assert result.stdout == ""
    assert user_config.read_text() == f"{INCLUDE_LINE}\n{original}"
    assert paths.ssh_include_path(env).is_file()
    assert f"{user_config}:3" in result.stderr
    second = run_th("ssh", "install")
    assert second.returncode == 1
    assert "already current" in second.stderr
    assert f"{user_config}:3" in second.stderr
    assert run_th("ssh", "install", "--dry-run").returncode == 0


def test_include_cycle_reports_ssh_error_and_one_duplicate(
    th_env, run_th, installed, example_config
):
    env, _ = th_env
    child = installed.parent / "cycle.conf"
    child.write_text(f"Include {installed}\nHost cluster\n")
    _append(installed, f"Include {child}\n")

    problems = ssh_problems(load_config(example_config, env), env)

    duplicates = [
        problem for problem in problems if problem.code == "ssh-duplicate-host"
    ]
    assert len(duplicates) == 1
    assert f"{child}:2" in duplicates[0].message
    result = run_th("ssh", "check")
    assert result.returncode == 1
    assert "ssh -G failed" in result.stderr
    assert "recursive configuration includes" in result.stderr
