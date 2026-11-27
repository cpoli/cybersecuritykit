"""Tests for cybersecuritykit.detection.systems.honeypot and .evaluation."""

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

SCANNER = "198.51.100.7"


def _lab(scan_seed=2):
    normal = network.benign_traffic(20.0, 2.0, seed=1)
    targets = [network.host_address(2, i) for i in range(1, 60)]
    scan = network.scan_traffic(SCANNER, targets, [22], start=5.0, seed=scan_seed)
    return network.merge_traffic(normal, scan)


def test_honeypot_flags_only_the_scanner():
    result = detection.honeypot(_lab(), ["203.0.113.44"])
    assert result.decoys == ("203.0.113.44",)
    assert result.sources == (SCANNER,)
    assert result.confusion.tp == 1 and result.confusion.fp == 0 and result.confusion.fn == 0
    assert result.confusion.tn > 0
    assert all(a.sensor == "honeypot" and a.kind == "decoy_contact" for a in result.alerts)
    assert all(a.dst == "203.0.113.44" and a.is_attack for a in result.alerts)


def test_honeypot_ignores_decoy_replies_and_unwatched_hosts():
    ping = network.Packet(0.0, "203.0.113.44", "203.0.113.45", "icmp", flags="echo")
    quiet = detection.honeypot(network.Traffic((ping,), 0.0, 1.0), ["203.0.113.44", "203.0.113.45"])
    assert quiet.alerts == () and quiet.sources == ()
    missed = detection.honeypot(_lab(), ["192.0.2.250"])
    assert missed.sources == () and missed.confusion.fn == 1


def test_honeypot_rejects_bad_input():
    with pytest.raises(ValueError, match="empty"):
        detection.honeypot(_lab(), [])
    with pytest.raises(ValueError):
        detection.honeypot(_lab(), ["10.0.0.1"])
    with pytest.raises(TypeError):
        detection.honeypot([], ["203.0.113.44"])


def test_flow_feature_values():
    (flow,) = detection.flows(network.scan_traffic(SCANNER, ["203.0.113.10"], [22], seed=1))
    assert [detection.flow_feature(flow, f) for f in detection.FLOW_FEATURES] == [
        "198.51.100.0/24",
        "22",
        "tcp",
        "REJ",
    ]
    with pytest.raises(ValueError, match="feature"):
        detection.flow_feature(flow, "ttl")
    with pytest.raises(TypeError):
        detection.flow_feature("flow", "state")


def test_one_feature_rule_learns_the_artifact_and_fails_without_it():
    lab = detection.flows(_lab())
    rule = detection.one_feature_rule(lab, lab, "orig_block")
    assert rule.attack_values == frozenset({"198.51.100.0/24"})
    assert (rule.train.tpr, rule.train.fpr) == (1.0, 0.0)
    # In the field the attacker comes from the client block, the artifact is gone.
    field = detection.flows(
        network.merge_traffic(
            network.benign_traffic(20.0, 2.0, seed=3),
            network.scan_traffic("192.0.2.77", ["203.0.113.10"], range(1, 21), seed=4),
        )
    )
    moved = detection.one_feature_rule(lab, field, "orig_block")
    assert moved.test.tpr == 0.0
    with pytest.raises(ValueError, match="feature"):
        detection.one_feature_rule(lab, lab, "ttl")
    with pytest.raises(ValueError, match="train"):
        detection.one_feature_rule([], lab, "state")
    with pytest.raises(ValueError, match="test"):
        detection.one_feature_rule(lab, [], "state")
    with pytest.raises(TypeError):
        detection.one_feature_rule([None], lab, "state")


def test_closed_world_detector_alarms_on_new_benign_services():
    week1 = detection.flows(network.benign_traffic(60.0, 2.0, servers=2, seed=1))
    same = detection.closed_world_detector(week1, week1)
    assert same.confusion.fp == 0 and same.novel_benign == ()
    week2 = detection.flows(network.benign_traffic(60.0, 2.0, servers=6, seed=2))
    result = detection.closed_world_detector(week1, week2)
    assert result.confusion.tp == 0 and result.confusion.fp > 0
    assert result.novel_benign and not set(result.novel_benign) & result.known
    attack = detection.flows(network.scan_traffic(SCANNER, ["203.0.113.99"], [23], seed=1))
    caught = detection.closed_world_detector(week1 + attack, attack)
    assert caught.confusion.tp == 1
