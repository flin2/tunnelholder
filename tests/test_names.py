import pytest

from tunnelholder.names import (
    Alias,
    AliasCollision,
    AliasOrigin,
    interface_name,
    interface_problems,
    name_problems,
    ssh_aliases,
)


@pytest.mark.parametrize(
    ("kind", "limit"),
    [("tunnel", 12), ("holder", 32), ("destination", 32), ("key", 32)],
)
def test_name_length_limits(kind: str, limit: int) -> None:
    name = "a" + "1" * (limit - 2) + "-"
    assert name_problems(kind, name) == []
    assert name_problems(kind, name + "b") == [
        f"{kind} name {name + 'b'!r} exceeds the {limit}-character limit"
    ]


@pytest.mark.parametrize(
    ("name", "fault"),
    [
        ("", "is empty"),
        ("bad_name", "may contain only lowercase letters, digits, and hyphens"),
        ("caf\xe9", "may contain only lowercase letters, digits, and hyphens"),
        ("1name", "must start with a lowercase letter"),
        ("-name", "must start with a lowercase letter"),
    ],
)
def test_name_rule(name: str, fault: str) -> None:
    assert name_problems("tunnel", name) == [f"tunnel name {name!r} {fault}"]


def test_name_reports_multiple_broken_rules() -> None:
    assert len(name_problems("tunnel", "A" * 13)) == 3


def test_example_aliases() -> None:
    aliases, collisions = ssh_aliases(
        {"cluster": ["direct", "vm", "office"], "store": ["vm"], "office": ["vm"]},
        {"vm": "lima", "office": "ssh", "lab": "local"},
    )
    assert aliases == [
        Alias("cluster", AliasOrigin("destination", "cluster", "direct")),
        Alias("cluster-vm", AliasOrigin("destination", "cluster", "vm")),
        Alias("cluster-office", AliasOrigin("destination", "cluster", "office")),
        Alias("store-vm", AliasOrigin("destination", "store", "vm")),
        Alias("office-vm", AliasOrigin("destination", "office", "vm")),
        Alias("vm", AliasOrigin("lima", "vm")),
    ]
    assert collisions == []


def test_direct_alias_conflicts_with_lima_holder() -> None:
    aliases, collisions = ssh_aliases({"vm": ["direct"]}, {"vm": "lima"})
    assert [alias.name for alias in aliases] == ["vm", "vm"]
    assert collisions == [AliasCollision(*aliases)]
    assert str(collisions[0].first.origin) == "destination 'vm' via direct route"
    assert str(collisions[0].second.origin) == "Lima holder 'vm'"


def test_routed_aliases_conflict() -> None:
    aliases, collisions = ssh_aliases(
        {"a-b": ["c"], "a": ["b-c"]}, {"c": "ssh", "b-c": "local"}
    )
    assert [alias.name for alias in aliases] == ["a-b-c", "a-b-c"]
    assert collisions == [AliasCollision(*aliases)]
    assert str(collisions[0].first.origin) == "destination 'a-b' through holder 'c'"
    assert str(collisions[0].second.origin) == "destination 'a' through holder 'b-c'"


def test_alias_collisions_casefold_and_include_every_pair() -> None:
    aliases, collisions = ssh_aliases(
        {"vm": ["direct"], "VM": ["direct"]}, {"Vm": "lima"}
    )
    assert [alias.name for alias in aliases] == ["vm", "VM", "Vm"]
    assert collisions == [
        AliasCollision(aliases[0], aliases[1]),
        AliasCollision(aliases[0], aliases[2]),
        AliasCollision(aliases[1], aliases[2]),
    ]


def test_interface_names() -> None:
    assert interface_name("a" * 12) == "th-" + "a" * 12
    override = "A1_b." + "c" * 9 + "-"
    assert len(override) == 15
    assert interface_problems(interface_name("campus", override)) == []
    assert interface_name("campus", override) == override
    assert interface_name("campus", "") == ""


@pytest.mark.parametrize(
    ("name", "fault"),
    [
        ("a" * 16, "exceeds the 15-character limit"),
        ("-dev", "must not start with a hyphen"),
        ("a/b", "may contain only letters, digits, underscores, periods, and hyphens"),
        (".", "is reserved"),
        ("..", "is reserved"),
        ("", "is empty"),
    ],
)
def test_interface_rule(name: str, fault: str) -> None:
    assert interface_problems(name) == [f"interface name {name!r} {fault}"]
