"""Tests for cybersecuritykit.detection.systems.reassembly."""

import itertools

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network


def _segment(t, seq, payload, protocol="tcp"):
    flags = "PA" if protocol == "tcp" else ""
    return network.Packet(
        t, "198.51.100.1", "203.0.113.1", protocol, 1, 80, flags, seq, payload=payload
    )


def test_reassemble_resolves_overlaps_by_policy():
    a, b = _segment(0.0, 100, b"abcd"), _segment(0.1, 102, b"XYef")
    assert detection.reassemble([a, b], "first") == b"abcdef"
    assert detection.reassemble([a, b], "last") == b"abXYef"
    # Arrival order is by time, not by list order.
    assert detection.reassemble([b, a], "first") == b"abcdef"


def test_reassemble_stops_at_a_hole_and_ignores_empty_segments():
    head, gap = _segment(0.0, 0, b"ab"), _segment(0.1, 5, b"zz")
    assert detection.reassemble([head, gap, _segment(0.2, 2, b"")]) == b"ab"
    assert detection.reassemble([]) == b""
    assert detection.reassemble([_segment(0.0, 9, b"")]) == b""


def test_reassemble_rejects_bad_input():
    with pytest.raises(ValueError, match="policy"):
        detection.reassemble([], "bsd")
    with pytest.raises(TypeError):
        detection.reassemble([_segment(0.0, 0, b"a", protocol="udp")])
    with pytest.raises(TypeError):
        detection.reassemble([b"abc"])


@pytest.mark.parametrize(
    ("nids", "host", "normalized"),
    list(itertools.product(detection.OVERLAP_POLICIES, detection.OVERLAP_POLICIES, (False, True))),
)
def test_overlap_evasion_succeeds_exactly_when_policies_differ(nids, host, normalized):
    result = detection.overlap_evasion(nids_policy=nids, host_policy=host, normalized=normalized)
    assert result.delivered or normalized
    assert result.evaded == (nids != host and not normalized)
    assert len(result.packets) == 3
    assert all(p.label == "evasion" for p in result.packets)
    if normalized:
        assert result.nids_stream == result.host_stream
    else:
        assert result.host_stream == b"TOY-EXPLOIT"


def test_overlap_evasion_rejects_bad_input():
    with pytest.raises(ValueError, match="two bytes"):
        detection.overlap_evasion(b"A")
    with pytest.raises(ValueError, match="decoy"):
        detection.overlap_evasion(b"xylophone")
    with pytest.raises(TypeError):
        detection.overlap_evasion("TOY")
    with pytest.raises(ValueError):
        detection.overlap_evasion(nids_policy="windows")
    with pytest.raises(ValueError):
        detection.overlap_evasion(host_policy="linux")
    with pytest.raises(TypeError):
        detection.overlap_evasion(normalized=1)
