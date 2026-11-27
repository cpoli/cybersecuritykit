"""Bellovin's RIP host-route injection, through the public API of cybersecuritykit.network."""

import dataclasses

import pytest

import cybersecuritykit as csk

network = csk.network
ATTACKER = "198.51.100.66"


def gateway_table():
    return network.RoutingTable(
        (
            network.Route("192.0.2.0/24", "192.0.2.1", 0, "connected"),
            network.Route("203.0.113.0/24", "198.51.100.1", 2, "rip"),
        )
    )


def test_lookup_takes_the_longest_matching_prefix():
    table = network.RoutingTable(
        (
            network.Route("203.0.113.0/25", "198.51.100.2", 5, "rip"),
            network.Route("203.0.113.0/24", "198.51.100.1", 2, "rip"),
        )
    )
    assert table.lookup("203.0.113.7").next_hop == "198.51.100.2"
    assert table.lookup("203.0.113.200").next_hop == "198.51.100.1"
    assert table.lookup("198.51.100.9") is None


def test_unreachable_routes_are_never_used():
    table = network.RoutingTable((network.Route("203.0.113.0/24", "198.51.100.1", 16, "rip"),))
    assert table.lookup("203.0.113.7") is None


def test_rip_adds_one_hop_and_prefers_shorter_paths():
    update = network.rip_update(
        gateway_table(), [("198.51.100.0/24", 1), ("203.0.113.0/24", 3)], sender="198.51.100.9"
    )
    new = update.table.lookup("198.51.100.20")
    assert (new.metric, new.next_hop) == (2, "198.51.100.9")
    # A metric-3 advert becomes 4, worse than the existing 2: ignored.
    assert update.table.lookup("203.0.113.7").next_hop == "198.51.100.1"
    assert [r.prefix for r in update.accepted] == ["198.51.100.0/24"]
    assert [r.prefix for r in update.rejected] == ["203.0.113.0/24"]


def test_the_current_next_hop_may_always_change_its_own_route():
    update = network.rip_update(gateway_table(), [("203.0.113.0/24", 15)], sender="198.51.100.1")
    # 15 + 1 = 16 is infinity: the neighbour withdrew the route.
    assert update.table.lookup("203.0.113.7") is None


def test_a_forged_host_route_captures_one_server():
    update = network.rip_update(gateway_table(), [("203.0.113.10/32", 0)], sender=ATTACKER)
    assert update.table.lookup("203.0.113.10").next_hop == ATTACKER
    assert update.table.lookup("203.0.113.11").next_hop == "198.51.100.1"


def test_skeptical_routers_refuse_host_routes_and_connected_networks():
    adverts = [("203.0.113.10/32", 0), ("192.0.2.0/25", 0), ("198.51.100.0/24", 1)]
    update = network.rip_update(gateway_table(), adverts, sender=ATTACKER, skeptical=True)
    assert update.table.lookup("203.0.113.10").next_hop == "198.51.100.1"
    assert update.table.lookup("192.0.2.5").source == "connected"
    assert [r.prefix for r in update.rejected] == ["203.0.113.10/32", "192.0.2.0/25"]
    assert [r.prefix for r in update.accepted] == ["198.51.100.0/24"]


def test_routes_and_updates_are_frozen():
    update = network.rip_update(gateway_table(), [], sender=ATTACKER)
    assert update.table == gateway_table()
    with pytest.raises(dataclasses.FrozenInstanceError):
        update.table.routes[0].metric = 1  # type: ignore[misc]


@pytest.mark.parametrize(
    ("args", "error", "match"),
    [
        (("8.8.8.0/24", "192.0.2.1", 1), ValueError, "prefix"),
        (("192.0.2.0/24", "192.0.2.1", 17), ValueError, "metric"),
        (("192.0.2.0/24", "192.0.2.1", 1, "ospf"), ValueError, "source"),
        (("192.0.2.0/24", 7, 1), TypeError, "next_hop"),
        ((5, "192.0.2.1", 1), TypeError, "prefix"),
        (("not a prefix", "192.0.2.1", 1), ValueError, "prefix"),
    ],
)
def test_route_validation(args, error, match):
    with pytest.raises(error, match=match):
        network.Route(*args)


def test_rip_update_validation():
    with pytest.raises(TypeError, match="table"):
        network.rip_update((), [], sender=ATTACKER)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="sender"):
        network.rip_update(gateway_table(), [], sender="10.0.0.1")
    with pytest.raises(ValueError, match="advert"):
        network.rip_update(gateway_table(), [("192.0.2.0/24",)], sender=ATTACKER)  # type: ignore[list-item]
    with pytest.raises(ValueError, match="metric"):
        network.rip_update(gateway_table(), [("192.0.2.0/24", 17)], sender=ATTACKER)
    with pytest.raises(TypeError, match="routes"):
        network.RoutingTable([1])  # type: ignore[list-item]
