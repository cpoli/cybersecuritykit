"""ZMap's cyclic-group scan order and Internet-wide scan times, through the public API."""

import ipaddress

import pytest

import cybersecuritykit as csk

network = csk.network


def index(address, prefix):
    return int(ipaddress.IPv4Address(address)) - int(ipaddress.IPv4Network(prefix).network_address)


def test_the_scan_prime_is_the_smallest_prime_above_the_space():
    # Durumeric, Wustrow and Halderman (2013): the IPv4 space uses p = 2^32 + 15.
    assert network.scan_prime(2**32) == 2**32 + 15
    assert network.scan_prime(256) == 257
    assert network.scan_prime(128) == 131


def test_the_order_visits_every_address_exactly_once():
    order = network.cyclic_scan_order("198.51.100.0/24", seed=1)
    hosts = [str(a) for a in ipaddress.IPv4Network("198.51.100.0/24")]
    assert order.prime == 257
    assert sorted(order.addresses, key=ipaddress.IPv4Address) == hosts
    half = network.cyclic_scan_order("203.0.113.0/25", seed=1)
    # p = 131 > 128: group elements above 128 are skipped.
    assert len(set(half.addresses)) == len(half.addresses) == 128


def test_each_step_multiplies_by_a_primitive_root():
    order = network.cyclic_scan_order("198.51.100.0/24", seed=3)
    p, g = order.prime, order.generator
    assert all(pow(g, (p - 1) // q, p) != 1 for q in (2,))  # 256 = 2^8
    elements = [index(a, order.prefix) + 1 for a in order.addresses]
    assert elements[0] == order.start
    assert all(b == a * g % p for a, b in zip(elements, elements[1:]))


def test_the_order_spreads_probes_across_the_block():
    order = network.cyclic_scan_order("198.51.100.0/24", seed=1)
    steps = [
        index(b, order.prefix) - index(a, order.prefix)
        for a, b in zip(order.addresses, order.addresses[1:])
    ]
    assert sum(abs(s) == 1 for s in steps) < 10


def test_orders_are_seeded():
    a = network.cyclic_scan_order("192.0.2.0/24", seed=5)
    assert a == network.cyclic_scan_order("192.0.2.0/24", seed=5)
    assert a.addresses != network.cyclic_scan_order("192.0.2.0/24", seed=6).addresses


def test_gigabit_line_rate_scans_ipv4_in_under_an_hour():
    # 84 bytes on the wire per minimum Ethernet frame: 10^9 / 672 packets a second.
    assert abs(network.GIGABIT_LINE_RATE - 1e9 / 672) < 1e-6
    full = network.internet_scan_time()
    assert full.targets == 2**32 and full.probes == 2**32
    assert abs(full.seconds - 2**32 / network.GIGABIT_LINE_RATE) < 1e-6
    assert 2880 < full.seconds < 2890
    # The paper's "under 45 minutes" covers about 3.7 billion allowed addresses.
    assert network.internet_scan_time(targets=3_700_000_000).seconds < 45 * 60


def test_ports_and_slow_scanners_multiply_the_time():
    base = network.internet_scan_time(rate=1000.0)
    assert base.seconds > 40 * 86400  # a nmap-like rate takes weeks
    two = network.internet_scan_time(ports=2, rate=1000.0)
    assert two.probes == 2 * base.probes
    assert abs(two.seconds - 2 * base.seconds) < 1e-6


def test_zmap_validation():
    with pytest.raises(ValueError, match="n"):
        network.scan_prime(0)
    with pytest.raises(ValueError, match="RFC 5737"):
        network.cyclic_scan_order("10.0.0.0/24")
    with pytest.raises(ValueError, match="targets"):
        network.internet_scan_time(targets=0)
    with pytest.raises(ValueError, match="ports"):
        network.internet_scan_time(ports=0)
    with pytest.raises(ValueError, match="rate"):
        network.internet_scan_time(rate=0.0)
