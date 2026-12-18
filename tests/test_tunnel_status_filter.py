import pytest

from tunnelholder import paths


@pytest.fixture
def default_holder():
    return "lab"


@pytest.fixture
def configured_holders(th_env, default_holder):
    env, _ = th_env
    path = paths.config_path(env)
    path.parent.mkdir(parents=True)
    path.write_text(
        f"""
default_holder = "{default_holder}"

[holder.office]
kind = "ssh"
ssh = "office"

[holder.lab]
kind = "ssh"
ssh = "lab"

[holder.vm]
kind = "lima"
ssh_port = 2223

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[tunnel.company]
kind = "tailscale"

[tunnel.personal]
kind = "tailscale"

[destination.desk]
host = "100.64.0.9"
tunnel = "company"
routes = ["office"]
""",
        encoding="utf-8",
    )


def _ssh_targets(calls):
    targets = set()
    for call in calls():
        if call["program"] == "ssh":
            args = call["args"]
            targets.add(args[args.index("--") + 1])
    return targets


@pytest.mark.parametrize(
    ("names", "tailnet"), [(("campus",), False), ((), True)], ids=["named", "all"]
)
def test_inspects_only_selected_holder(
    configured_holders, run_th, loopback_holder, calls, names, tailnet
):
    loopback_holder("office")
    result = run_th("tunnel", "status", *names, "--on", "office")
    assert result.returncode == 0, (result.stdout, result.stderr)
    rows = result.stdout.splitlines()
    assert "campus on office: down" in rows
    assert any(row.startswith("company on office: Stopped") for row in rows) is tailnet
    assert all("personal on " not in row for row in rows)
    assert all("TCP " not in row for row in rows)
    assert _ssh_targets(calls) == {"office"}
    assert all(call["program"] != "limactl" for call in calls())


def test_unknown_holder_fails_before_observing(configured_holders, run_th, calls):
    result = run_th("tunnel", "status", "--on", "absent")
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert "No holder named 'absent' is configured." in result.stderr
    assert not calls()


@pytest.mark.parametrize(
    ("default_holder", "options"),
    [("lab", ()), ("office", ("--on", "lab"))],
    ids=["implicit", "explicit"],
)
def test_named_ad_hoc_tailnet_on_available_holder(
    configured_holders, run_th, loopback_holder, calls, options
):
    loopback_holder("lab")
    result = run_th("tunnel", "status", "personal", *options)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.startswith("personal on lab: Stopped")
    assert _ssh_targets(calls) == {"lab"}


@pytest.mark.parametrize(
    ("default_holder", "options"),
    [("office", ()), ("lab", ("--on", "office"))],
    ids=["implicit", "explicit"],
)
def test_conflicting_tailnet_fails_before_observing(
    configured_holders, run_th, calls, options
):
    result = run_th("tunnel", "status", "personal", *options)
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert "expected to carry tailnet 'company'" in result.stderr
    assert not calls()


@pytest.mark.parametrize("default_holder", ["office", "lab"])
def test_all_tailnets_use_only_compatible_defaults(
    configured_holders, run_th, loopback_holder, default_holder
):
    loopback_holder("office")
    loopback_holder("lab")
    result = run_th("tunnel", "status")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "company on office: Stopped" in result.stdout
    assert "company on lab" not in result.stdout
    assert "personal on office" not in result.stdout
    assert ("personal on lab: Stopped" in result.stdout) is (default_holder == "lab")


@pytest.mark.parametrize(
    ("instances", "status"),
    [({"th-vm": {"status": "Stopped"}}, "stopped"), ({}, "missing")],
)
def test_inactive_lima_is_not_dialed(
    configured_holders, run_th, state, calls, instances, status
):
    state.update(lambda data: data.update(instances=instances))
    result = run_th("tunnel", "status", "campus", "--on", "vm")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert f"vm: {status}" in result.stdout.splitlines()
    assert any(
        call["program"] == "limactl" and "list" in call["args"] for call in calls()
    )
    assert all(call["program"] != "ssh" for call in calls())
