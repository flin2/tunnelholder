"""Keep a tunnel's own state apart from its destinations' answers."""

import pytest

from tunnelholder.tunnel import openconnect, probes
from tunnelholder.tunnel.status import TailnetObservation, VpnObservation

_OK = probes.row("a.example", 22, "ok")
_REFUSED = probes.row("b.example", 22, "refused")
_SILENT = probes.row("c.example", 443, "no response")


def test_only_a_refusal_extends_the_interface_3_row():
    assert _OK == {"host": "a.example", "port": 22, "ok": True}
    assert _SILENT == {"host": "c.example", "port": 443, "ok": False}
    assert _REFUSED == {"host": "b.example", "port": 22, "ok": False, "refused": True}
    assert [probes.result_of(row) for row in (_OK, _REFUSED, _SILENT)] == [
        "ok",
        "refused",
        "no response",
    ]


@pytest.mark.parametrize(
    "rows, traffic, message",
    [
        ([], None, "Tunnel 'campus' is up."),
        ([_OK], "confirmed", "Tunnel 'campus' is up."),
        (
            [_OK, _SILENT],
            "confirmed",
            "Tunnel 'campus' is up. No TCP response from c.example:443.",
        ),
        (
            [_REFUSED],
            "confirmed",
            "Tunnel 'campus' is up. Connection refused by b.example:22.",
        ),
        (
            [_SILENT],
            "unconfirmed",
            "Tunnel 'campus' is up, traffic not confirmed. "
            "No TCP response from c.example:443.",
        ),
    ],
)
def test_traffic_and_start_message(capsys, rows, traffic, message):
    assert probes.traffic(rows) == traffic
    probes.show_start("campus", rows)
    assert message in capsys.readouterr().err


def _vpn(rows, dev="camp0", dns=None, **changes):
    entry = {
        "process": "running",
        "mode": "system",
        "interface_present": True,
        "record": {"interface": "camp0"},
        **changes,
    }
    routes = {row["host"]: {"address": row["host"], "dev": dev} for row in rows}
    return VpnObservation(
        entry, {"hosts": routes, "default": ["eth0"]}, rows, "system", False, True, dns
    )


def test_a_silent_destination_does_not_degrade_the_tunnel():
    vpn = _vpn([_SILENT])
    assert (vpn.health(), vpn.traffic()) == ("up", "unconfirmed")
    assert _vpn([_SILENT, _REFUSED]).traffic() == "confirmed"
    assert _vpn([]).traffic() is None
    tailnet = TailnetObservation({"backend_state": "Running"}, [_SILENT], True)
    assert (tailnet.health(), tailnet.traffic()) == ("up", "unconfirmed")


def test_an_answer_outside_the_tunnel_does_not_confirm_it():
    vpn = _vpn([_OK], dev="eth0")
    assert (vpn.health(), vpn.traffic()) == ("degraded", None)


@pytest.mark.parametrize(
    "change", [{"interface_present": False}, {"process": "gone"}, {"mode": "namespace"}]
)
def test_a_fault_of_the_tunnel_is_still_reported(change):
    assert _vpn([_OK], **change).health() != "up"


@pytest.mark.parametrize(
    "answers, result",
    [
        (("ok", "ok"), "ok"),
        (("ok", "no response"), "no response"),
        (("no response", "refused"), "refused"),
        ((None, None), "no response"),
    ],
)
def test_a_host_needs_every_address_and_any_refusal_counts(answers, result):
    addresses = {"a.example": ["192.0.2.1", "192.0.2.2"], "none.example": []}
    observed = {
        "probes": [
            {"address": address, "port": 22, **_reply(answer)}
            for address, answer in zip(addresses["a.example"], answers, strict=True)
            if answer is not None
        ]
    }
    wanted = [["a.example", 22], ["none.example", 22]]
    assert openconnect._probe_results(addresses, wanted, observed) == [
        result,
        "no response",
    ]


def _reply(answer):
    row = probes.row("", 0, answer)
    return {key: row[key] for key in ("ok", "refused") if key in row}


def test_vpn_dns_settles_what_silent_destinations_leave_open(capsys):
    working = _vpn([_SILENT], dns="answered")
    assert (working.health(), working.traffic()) == ("up", "confirmed")
    broken = _vpn([_SILENT], dns="silent")
    assert (broken.health(), broken.traffic()) == ("degraded", "unconfirmed")
    # A tunnel without destinations is judged by its DNS alone.
    assert _vpn([], dns="answered").traffic() == "confirmed"
    assert _vpn([], dns="silent").health() == "degraded"
    probes.show_start("campus", [_SILENT], dns="answered")
    assert (
        "Tunnel 'campus' is up. No TCP response from c.example:443."
        in capsys.readouterr().err
    )
