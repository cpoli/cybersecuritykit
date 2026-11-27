"""Tests for cybersecuritykit.detection.systems.bro and .cusum."""

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

VICTIM = "203.0.113.10"


def test_bro_event_engine_on_benign_traffic():
    normal = network.benign_traffic(30.0, 10.0, seed=1)
    result = detection.bro(normal, hot_uris=["/news"])
    names = {event.name for event in result.events}
    assert names == {"connection_established", "http_request", "dns_request", "connection_finished"}
    assert names <= set(detection.BRO_EVENTS)
    assert [e.time for e in result.events] == sorted(e.time for e in result.events)
    requests = [e for e in result.events if e.name == "http_request"]
    assert {e.detail for e in requests} <= {"/", "/about", "/index.html", "/news", "/style.css"}
    hot = [a for a in result.notices if a.kind == "HotURI"]
    assert len(hot) == sum("/news" in e.detail for e in requests) > 0
    assert all(a.sensor == "bro" and not a.is_attack for a in hot)
    assert detection.bro(normal).notices == ()


def test_bro_reports_each_scanner_once_at_the_threshold():
    scan = network.scan_traffic("198.51.100.7", [VICTIM], range(1, 31), open_ports=[22], seed=1)
    result = detection.bro(scan, scan_threshold=20)
    assert [(a.src, a.kind, a.is_attack) for a in result.notices] == [
        ("198.51.100.7", "PortScan", True)
    ]
    names = {event.name for event in result.events}
    assert "connection_rejected" in names and "connection_established" in names
    assert detection.bro(scan, scan_threshold=30).notices == ()


def test_bro_counts_unanswered_attempts_as_failures():
    attempts = tuple(
        network.Packet(float(i), "198.51.100.9", VICTIM, "tcp", 40000 + i, 1000 + i, "S")
        for i in range(3)
    )
    result = detection.bro(network.Traffic(attempts, 0.0, 3.0), scan_threshold=3)
    assert {e.name for e in result.events} == {"connection_attempt"}
    assert len(result.notices) == 1


def test_bro_rejects_bad_input():
    normal = network.benign_traffic(2.0, 1.0, seed=1)
    with pytest.raises(TypeError):
        detection.bro([])
    with pytest.raises(ValueError):
        detection.bro(normal, scan_threshold=0)
    with pytest.raises(TypeError, match="hot_uris"):
        detection.bro(normal, hot_uris=[""])
    with pytest.raises(TypeError, match="hot_uris"):
        detection.bro(normal, hot_uris=[b"/news"])


def test_cusum_is_quiet_on_normal_traffic_and_fires_on_a_flood():
    normal = network.benign_traffic(30.0, 10.0, seed=1)
    quiet = detection.syn_fin_cusum(normal)
    assert not quiet.detected and quiet.alarm_time is None
    assert len(quiet.times) == len(quiet.statistic) == 30
    assert all(y >= 0 for y in quiet.statistic)
    flood = network.syn_flood_traffic(VICTIM, start=20.0, duration=5.0, rate=50.0, seed=2)
    loud = detection.syn_fin_cusum(network.merge_traffic(normal, flood))
    assert loud.detected and 20.0 < loud.alarm_time <= 22.0
    assert max(loud.x) > loud.drift
    assert (loud.drift, loud.threshold) == (0.5, 2.0)


def test_cusum_page_recursion_on_a_hand_built_trace():
    # Two unanswered SYNs in the first second, none after: X = (2, 0), y = (1.5, 1.0).
    syns = tuple(
        network.Packet(0.1 * (i + 1), "198.51.100.9", VICTIM, "tcp", 40000 + i, 80, "S")
        for i in range(2)
    )
    mid = network.Packet(0.5, "198.51.100.9", VICTIM, "tcp", 40009, 80, "PA", payload=b"x")
    result = detection.syn_fin_cusum(network.Traffic((*syns, mid), 0.0, 2.0), threshold=1.2)
    assert result.syns == (2, 0) and result.fins == (0, 0)
    assert result.x == (2.0, 0.0)
    assert result.statistic == (1.5, 1.0)
    assert result.alarm_time == 1.0
    empty = detection.syn_fin_cusum(network.Traffic((), 5.0, 5.0))
    assert empty.times == (6.0,) and not empty.detected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"interval": 0.0},
        {"drift": -1.0},
        {"threshold": 0.0},
        {"smoothing": 0.0},
        {"smoothing": 2.0},
    ],
)
def test_cusum_rejects_bad_parameters(kwargs):
    with pytest.raises(ValueError):
        detection.syn_fin_cusum(network.benign_traffic(2.0, 1.0, seed=1), **kwargs)
