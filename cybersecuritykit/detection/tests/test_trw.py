"""Tests for cybersecuritykit.detection.systems.trw."""

import math

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

SCANNER = "198.51.100.7"


def _contact(t, src, dst, protocol, answered):
    """One first contact: a TCP handshake or a UDP query, answered or not."""
    if protocol == "tcp":
        out = [network.Packet(t, src, dst, "tcp", 40000, 80, "S")]
        if answered:
            out.append(network.Packet(t + 0.01, dst, src, "tcp", 80, 40000, "SA"))
            out.append(network.Packet(t + 0.02, src, dst, "tcp", 40000, 80, "A"))
        return out
    out = [network.Packet(t, src, dst, "udp", 5353, 53, payload=b"q")]
    if answered:
        out.append(network.Packet(t + 0.01, dst, src, "udp", 53, 5353, payload=b"a"))
    return out


def test_trw_flags_a_scanner_after_four_failures():
    # Each failure multiplies the ratio by (1 - 0.2) / (1 - 0.8) = 4; 4**4 = 256 >= 99.
    targets = [network.host_address(2, i) for i in range(20, 40)]
    scan = network.scan_traffic(SCANNER, targets, [445], seed=1)
    result = detection.threshold_random_walk(scan)
    (decision,) = result.decisions
    assert result.scanners == (SCANNER,)
    assert decision.attempts == 4 and decision.outcomes == (False,) * 4
    assert all(abs(r - 4.0 ** (i + 1)) < 1e-9 for i, r in enumerate(decision.ratios))
    assert decision.label == "port_scan"
    assert abs(result.eta1 - 99.0) < 1e-12 and abs(result.eta0 - 0.01 / 0.99) < 1e-12


def test_trw_clears_benign_sources_and_leaves_short_walks_pending():
    normal = network.benign_traffic(30.0, 10.0, seed=1)
    result = detection.threshold_random_walk(normal)
    assert result.scanners == ()
    assert {d.decision for d in result.decisions} <= {"benign", "pending"}
    assert all(d.label == "benign" for d in result.decisions)
    packets = (
        _contact(0.0, "192.0.2.5", "203.0.113.1", "udp", True)
        + _contact(1.0, "192.0.2.5", "203.0.113.1", "tcp", False)
        + _contact(2.0, "192.0.2.5", "203.0.113.2", "udp", False)
        + [network.Packet(3.0, "192.0.2.5", "203.0.113.3", "icmp", flags="echo")]
    )
    short = detection.threshold_random_walk(network.Traffic(tuple(packets), 0.0, 4.0))
    (decision,) = short.decisions
    # The repeat contact to 203.0.113.1 and the ICMP echo are not first contacts.
    assert decision.outcomes == (True, False)
    assert decision.decision == "pending"
    assert abs(decision.ratios[-1] - 0.25 * 4.0) < 1e-12


def test_trw_benign_verdict_on_successful_contacts():
    packets = [
        p
        for i in range(4)
        for p in _contact(float(i), "192.0.2.5", f"203.0.113.{i + 1}", "tcp", True)
    ]
    result = detection.threshold_random_walk(network.Traffic(tuple(packets), 0.0, 5.0))
    # Each success multiplies by 0.2 / 0.8; 0.25**4 < 0.0101 <= 0.25**3.
    assert result.decisions[0].decision == "benign"
    assert result.decisions[0].attempts == 4


def test_wald_expected_attempts():
    expected = detection.trw_expected_attempts()
    assert (round(expected.scanner, 1), round(expected.benign, 1)) == (5.4, 5.4)
    # Independent check of E[N | H1] for a lopsided parameter set.
    theta0, theta1, alpha, beta = 0.9, 0.3, 0.05, 0.9
    ln1, ln0 = math.log(beta / alpha), math.log((1 - beta) / (1 - alpha))
    drift1 = theta1 * math.log(theta1 / theta0) + (1 - theta1) * math.log(
        (1 - theta1) / (1 - theta0)
    )
    value = detection.trw_expected_attempts(theta0, theta1, alpha, beta)
    assert abs(value.scanner - (beta * ln1 + (1 - beta) * ln0) / drift1) < 1e-12
    assert value.benign > 0


@pytest.mark.parametrize(
    ("args", "match"),
    [
        ((0.0, 0.2, 0.01, 0.99), "strictly"),
        ((0.8, 0.2, 0.01, 1.0), "strictly"),
        ((0.2, 0.8, 0.01, 0.99), "theta1"),
        ((0.8, 0.2, 0.5, 0.5), "alpha"),
        ((0.8, 0.2, 1.5, 0.99), "alpha"),
    ],
)
def test_trw_rejects_bad_parameters(args, match):
    with pytest.raises(ValueError, match=match):
        detection.trw_expected_attempts(*args)
    theta0, theta1, alpha, beta = args
    with pytest.raises(ValueError, match=match):
        detection.threshold_random_walk(
            network.Traffic((), 0.0, 1.0), theta0=theta0, theta1=theta1, alpha=alpha, beta=beta
        )


def test_trw_requires_a_trace():
    with pytest.raises(TypeError):
        detection.threshold_random_walk(())
