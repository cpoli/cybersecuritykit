"""The Smurf amplification attack, through the public API of cybersecuritykit.network."""

import ipaddress

import pytest

import cybersecuritykit as csk

network = csk.network
AMPLIFIERS = ipaddress.IPv4Network("198.51.100.0/24")


def test_every_responding_host_multiplies_the_request():
    result = network.smurf_attack(hosts=40, requests=10, respond=1.0, seed=1)
    assert result.replies == 40 * 10
    assert result.request_bytes == 10 * (20 + 8 + 56)
    assert result.reply_bytes == 40 * result.request_bytes
    assert result.amplification == 40.0


def test_amplification_tracks_the_responding_fraction():
    result = network.smurf_attack(hosts=200, requests=20, respond=0.5, seed=2)
    assert 80 < result.amplification < 120
    assert result.amplification == result.reply_bytes / result.request_bytes


def test_the_trace_spoofs_the_victim_and_hits_the_broadcast_address():
    result = network.smurf_attack(hosts=20, requests=5, victim="192.0.2.10", seed=3)
    requests = [p for p in result.traffic.packets if p.flags == "echo"]
    replies = [p for p in result.traffic.packets if p.flags == "echo-reply"]
    assert len(requests) == result.requests == 5
    assert all(p.src == "192.0.2.10" and p.dst == "198.51.100.255" for p in requests)
    assert all(p.dst == "192.0.2.10" for p in replies)
    sources = {ipaddress.IPv4Address(p.src) for p in replies}
    assert all(s in AMPLIFIERS and s != AMPLIFIERS.broadcast_address for s in sources)
    assert result.traffic.labels == ("smurf",)
    times = [p.time for p in result.traffic.packets]
    assert times == sorted(times)


def test_turning_off_directed_broadcast_stops_the_attack():
    # RFC 2644 (1999): routers must drop directed broadcasts by default.
    result = network.smurf_attack(hosts=100, requests=10, directed_broadcast=False, seed=1)
    assert result.replies == 0 and result.reply_bytes == 0
    assert result.amplification == 0.0
    assert not result.directed_broadcast


def test_seeded():
    a = network.smurf_attack(seed=7)
    assert a == network.smurf_attack(seed=7)
    assert a != network.smurf_attack(seed=8)


def test_smurf_validation():
    with pytest.raises(ValueError, match="hosts"):
        network.smurf_attack(hosts=255)
    with pytest.raises(ValueError, match="hosts"):
        network.smurf_attack(hosts=0)
    with pytest.raises(ValueError, match="requests"):
        network.smurf_attack(requests=0)
    with pytest.raises(ValueError, match="respond"):
        network.smurf_attack(respond=1.5)
    with pytest.raises(ValueError, match="victim"):
        network.smurf_attack(victim="10.0.0.1")
    with pytest.raises(ValueError, match="victim"):
        network.smurf_attack(victim="198.51.100.9")
