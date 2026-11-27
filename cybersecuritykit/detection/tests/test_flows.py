"""Tests for cybersecuritykit.detection.systems.flows."""

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

C, S = "192.0.2.10", "203.0.113.10"


def _trace(*specs):
    """Build a trace from (direction, flags, payload) with '>' client to server."""
    packets = []
    for i, (direction, flags, payload) in enumerate(specs):
        src, dst, sport, dport = (C, S, 40000, 80) if direction == ">" else (S, C, 80, 40000)
        packets.append(
            network.Packet(float(i), src, dst, "tcp", sport, dport, flags, payload=payload)
        )
    return network.Traffic(tuple(packets), 0.0, float(len(specs)))


@pytest.mark.parametrize(
    ("specs", "state"),
    [
        ([(">", "S", b"")], "S0"),
        ([(">", "S", b""), ("<", "RA", b"")], "REJ"),
        ([(">", "S", b""), ("<", "SA", b""), (">", "A", b"")], "S1"),
        (
            [(">", "S", b""), ("<", "SA", b""), (">", "FA", b""), ("<", "FA", b"")],
            "SF",
        ),
        ([(">", "S", b""), ("<", "SA", b""), (">", "FA", b"")], "S1"),
        ([(">", "S", b""), ("<", "SA", b""), (">", "R", b"")], "RSTO"),
        ([(">", "S", b""), ("<", "SA", b""), ("<", "R", b"")], "RSTR"),
        ([(">", "PA", b"mid-stream")], "OTH"),
        ([(">", "S", b""), (">", "S", b"")], "S0"),
    ],
)
def test_tcp_flow_states(specs, state):
    (flow,) = detection.flows(_trace(*specs))
    assert flow.state == state
    assert flow.protocol == "tcp"
    assert flow.packets == len(specs)


def test_flow_bytes_payload_and_direction():
    trace = _trace(
        (">", "S", b""),
        ("<", "SA", b""),
        (">", "PA", b"GET / HTTP/1.1"),
        (">", "PA", b"more"),
        ("<", "PA", b"200 OK"),
        (">", "FA", b""),
        ("<", "FA", b""),
    )
    (flow,) = detection.flows(trace)
    assert (flow.orig, flow.resp, flow.orig_port, flow.resp_port) == (C, S, 40000, 80)
    assert (flow.orig_bytes, flow.resp_bytes) == (18, 6)
    assert flow.payload == b"GET / HTTP/1.1"
    assert (flow.start, flow.end) == (0.0, 6.0)
    assert not flow.is_attack


def test_udp_and_icmp_states_and_scan_states():
    ask = network.Packet(0.0, C, "203.0.113.53", "udp", 5353, 53, payload=b"q")
    answer = network.Packet(0.1, "203.0.113.53", C, "udp", 53, 5353, payload=b"a")
    lost = network.Packet(0.2, C, "203.0.113.53", "udp", 5354, 53, payload=b"q")
    ping = network.Packet(0.3, C, S, "icmp", flags="echo")
    trace = network.Traffic((ask, answer, lost, ping), 0.0, 1.0)
    assert [f.state for f in detection.flows(trace)] == ["SF", "S0", "S0"]
    scan = network.scan_traffic("198.51.100.7", [S], [22, 80], open_ports=[80], seed=1)
    found = sorted((f.resp_port, f.state, f.is_attack) for f in detection.flows(scan))
    assert found == [(22, "REJ", True), (80, "RSTO", True)]
    assert set(detection.ESTABLISHED_STATES) < set(detection.FLOW_STATES)


def test_flows_requires_a_trace():
    with pytest.raises(TypeError, match="Traffic"):
        detection.flows([])
