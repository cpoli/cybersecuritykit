"""Probabilistic packet marking for IP traceback, through the public network API."""

import math

import pytest

import cybersecuritykit as csk

network = csk.network


def test_bound_matches_savage_et_al():
    # Savage et al. (2000), section 4.2: E[X] < ln(d) / (p (1 - p)^(d - 1)),
    # the coupon-collector bound driven by the rarest (farthest) mark.
    bound = network.marking_bound(10, 0.1)
    assert abs(bound - math.log(10) / (0.1 * 0.9**9)) < 1e-10
    assert 59 < bound < 60
    assert network.marking_bound(1, 0.5) == 0.0


def test_the_victim_rebuilds_the_attack_path():
    result = network.packet_marking(path_length=8, p=0.1, seed=1)
    assert result.complete
    assert result.path == tuple(network.host_address(1, k) for k in range(8, 0, -1))
    assert sum(result.marks) <= result.packets
    assert len(result.marks) == 8


def test_far_routers_mark_less_often():
    # A mark from the router k hops away survives with probability p (1 - p)^k.
    result = network.packet_marking(
        path_length=6, p=0.2, max_packets=20000, seed=2, stop_when_complete=False
    )
    assert result.packets == 20000
    for k, count in enumerate(result.marks):
        expected = 20000 * 0.2 * 0.8**k
        assert abs(count - expected) < 5 * math.sqrt(expected)


def test_mean_packets_needed_tracks_the_estimate():
    d, p = 10, 1 / 25
    runs = [network.packet_marking(path_length=d, p=p, seed=s).packets for s in range(60)]
    mean = sum(runs) / len(runs)
    estimate = network.marking_bound(d, p)
    # The paper writes ln d where the coupon-collector bound has H_d.
    harmonic = sum(1 / i for i in range(1, d + 1))
    assert 0.75 * estimate < mean < estimate * harmonic / math.log(d)


def test_an_unfinished_trace_reports_the_near_end_only():
    result = network.packet_marking(path_length=12, p=0.05, max_packets=10, seed=3)
    assert not result.complete
    assert result.packets == 10
    nearest = network.host_address(1, 1)
    assert result.path == () or result.path[-1] == nearest
    assert len(result.path) < 12


def test_marking_validation():
    with pytest.raises(ValueError, match="path_length"):
        network.packet_marking(path_length=0)
    with pytest.raises(ValueError, match="path_length"):
        network.packet_marking(path_length=255)
    with pytest.raises(ValueError, match="p"):
        network.packet_marking(p=0.0)
    with pytest.raises(ValueError, match="max_packets"):
        network.packet_marking(max_packets=0)
    with pytest.raises(ValueError, match="d"):
        network.marking_bound(0, 0.1)
    with pytest.raises(ValueError, match="p"):
        network.marking_bound(5, 1.0)
