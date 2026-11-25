"""Synthetic traffic and simulated addresses, through the public API of cybersecuritykit.network."""

import dataclasses
import ipaddress

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

network = csk.network
DOCS = [ipaddress.ip_network(block) for block in csk.constants.DOCUMENTATION_NETWORKS]


def _documentation(address):
    return any(ipaddress.ip_address(address) in block for block in DOCS)


def test_host_address_and_name_stay_in_reserved_space():
    assert network.host_address(0, 10) == "192.0.2.10"
    assert network.host_address(1, 255) == "198.51.100.255"
    assert network.host_address(2, 0) == "203.0.113.0"
    assert network.host_name("www") == "www.example.test"
    with pytest.raises(ValueError, match="block"):
        network.host_address(3, 1)
    with pytest.raises(ValueError, match="index"):
        network.host_address(0, 256)
    with pytest.raises(ValueError, match="label"):
        network.host_name("Not A Label")
    with pytest.raises(ValueError, match="label"):
        network.host_name("")


def test_packet_size_adds_ip_and_transport_headers():
    tcp = network.Packet(0.0, "192.0.2.1", "203.0.113.1", "tcp", 1234, 80, "S")
    udp = network.Packet(0.0, "192.0.2.1", "203.0.113.1", "udp", 1234, 53, payload=b"abcd")
    icmp = network.Packet(0.0, "192.0.2.1", "203.0.113.1", "icmp", flags="echo")
    assert (tcp.size, udp.size, icmp.size) == (40, 32, 28)
    assert tcp.label == "benign"


@pytest.mark.parametrize(
    ("kwargs", "error", "match"),
    [
        ({"src": "8.8.8.8"}, ValueError, "RFC 5737"),
        ({"src": "not an address"}, ValueError, "IPv4"),
        ({"dst": 3}, TypeError, "string"),
        ({"protocol": "sctp"}, ValueError, "protocol"),
        ({"sport": 70000}, ValueError, "65535"),
        ({"flags": "SZ"}, ValueError, "flags"),
        ({"flags": "SS"}, ValueError, "flags"),
        ({"seq": 2**32}, ValueError, "2\\*\\*32"),
        ({"time": -1.0}, ValueError, "time"),
        ({"time": True}, TypeError, "time"),
        ({"payload": bytearray(b"x")}, TypeError, "bytes"),
        ({"label": ""}, ValueError, "label"),
        ({"protocol": "icmp", "flags": "S"}, ValueError, "ICMP"),
        ({"protocol": "udp", "flags": "S"}, ValueError, "UDP"),
    ],
)
def test_packet_rejects_malformed_fields(kwargs, error, match):
    fields = {"time": 0.0, "src": "192.0.2.1", "dst": "203.0.113.1", "protocol": "tcp"}
    fields.update(kwargs)
    with pytest.raises(error, match=match):
        network.Packet(**fields)


def test_benign_traffic_is_seeded_sorted_and_reserved():
    first = network.benign_traffic(30.0, 2.0, seed=7)
    again = network.benign_traffic(30.0, 2.0, seed=7)
    other = network.benign_traffic(30.0, 2.0, seed=8)
    assert first == again and first != other
    times = [packet.time for packet in first.packets]
    assert times == sorted(times)
    assert all(_documentation(p.src) and _documentation(p.dst) for p in first.packets)
    assert first.labels == ("benign",)
    assert (first.start, first.end) == (0.0, 30.0)
    # Every web session opens with a three-way handshake to port 80.
    syns = [p for p in first.packets if p.protocol == "tcp" and p.flags == "S"]
    synacks = [p for p in first.packets if p.protocol == "tcp" and p.flags == "SA"]
    assert syns and len(syns) == len(synacks)
    assert all(p.dport == 80 for p in syns)
    dns = [p for p in first.packets if p.protocol == "udp"]
    assert dns and all(53 in (p.sport, p.dport) for p in dns)
    requests = [p for p in first.packets if p.payload.startswith(b"GET ")]
    assert requests and all(b"Host: www.example.test" in p.payload for p in requests)


def test_benign_traffic_rate_sets_the_session_count():
    # Poisson sessions: about rate * duration of them, each with a handshake or a lookup.
    traffic = network.benign_traffic(200.0, 1.0, seed=3)
    sessions = sum(
        1
        for p in traffic.packets
        if (p.protocol == "tcp" and p.flags == "S") or (p.protocol == "udp" and p.dport == 53)
    )
    assert 150 < sessions < 250


def test_syn_flood_traffic_spoofs_sources_and_draws_backscatter():
    flood = network.syn_flood_traffic("203.0.113.10", start=5.0, duration=2.0, rate=200.0, seed=1)
    syns = [p for p in flood.packets if p.flags == "S"]
    replies = [p for p in flood.packets if p.flags == "SA"]
    assert flood.labels == ("syn_flood",)
    assert 300 < len(syns) < 500 and len(replies) == len(syns)
    assert all(p.dst == "203.0.113.10" and p.dport == 80 for p in syns)
    assert all(5.0 <= p.time for p in flood.packets)
    assert len({p.src for p in syns}) > 100
    quiet = network.syn_flood_traffic("203.0.113.10", rate=50.0, responses=False, seed=1)
    assert all(p.flags == "S" for p in quiet.packets)


def test_scan_traffic_answers_open_and_closed_ports():
    scan = network.scan_traffic(
        "198.51.100.66", ["203.0.113.10"], range(20, 30), open_ports=[22, 25], seed=2
    )
    probes = [p for p in scan.packets if p.src == "198.51.100.66" and p.flags == "S"]
    assert sorted(p.dport for p in probes) == list(range(20, 30))
    assert [p.dport for p in probes] != sorted(p.dport for p in probes)  # shuffled order
    answers = {p.sport: p.flags for p in scan.packets if p.src == "203.0.113.10"}
    assert answers[22] == answers[25] == "SA"
    assert answers[20] == "RA"
    # A half-open scan resets every connection the target accepted.
    resets = [p for p in scan.packets if p.src == "198.51.100.66" and p.flags == "R"]
    assert sorted(p.dport for p in resets) == [22, 25]
    assert scan.labels == ("port_scan",)


def test_merge_traffic_interleaves_and_filters_by_label():
    benign = network.benign_traffic(10.0, 1.0, seed=1)
    flood = network.syn_flood_traffic("203.0.113.10", start=3.0, duration=1.0, rate=50.0, seed=1)
    merged = network.merge_traffic(benign, flood)
    assert len(merged) == len(benign) + len(flood)
    assert merged.labels == ("benign", "syn_flood")
    assert merged.labelled("syn_flood").packets == flood.packets
    assert (merged.start, merged.end) == (0.0, 10.0)
    with pytest.raises(ValueError, match="at least one"):
        network.merge_traffic()


def test_traffic_is_frozen():
    traffic = network.benign_traffic(5.0, 1.0, seed=1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        traffic.end = 1.0  # type: ignore[misc]


@settings(max_examples=25, deadline=None)
@given(seed=st.integers(min_value=0, max_value=10**6))
def test_generated_packets_never_leave_documentation_space(seed):
    traffic = network.merge_traffic(
        network.benign_traffic(5.0, 2.0, seed=seed),
        network.syn_flood_traffic("192.0.2.80", duration=0.5, rate=40.0, seed=seed),
    )
    assert all(_documentation(p.src) and _documentation(p.dst) for p in traffic.packets)


def test_generators_validate_their_arguments():
    with pytest.raises(ValueError, match="positive"):
        network.benign_traffic(0.0, 1.0)
    with pytest.raises(ValueError, match="clients"):
        network.benign_traffic(1.0, 1.0, clients=0)
    with pytest.raises(ValueError, match="RFC 5737"):
        network.syn_flood_traffic("10.0.0.1")
    with pytest.raises(ValueError, match="start"):
        network.syn_flood_traffic("192.0.2.1", start=-1.0)
    with pytest.raises(ValueError, match="targets"):
        network.scan_traffic("198.51.100.66", [], [80])
    with pytest.raises(ValueError, match="ports"):
        network.scan_traffic("198.51.100.66", ["192.0.2.1"], [])
    with pytest.raises(TypeError, match="seed"):
        network.benign_traffic(1.0, 1.0, seed="x")  # type: ignore[arg-type]


def test_sessions_that_overrun_the_window_are_dropped_whole():
    trace = network.benign_traffic(0.05, 400.0, seed=2)
    assert all(packet.time <= trace.end for packet in trace.packets)
    full = network.benign_traffic(1.0, 400.0, seed=2)
    assert len(trace) < len(full)


def test_benign_traffic_bounds_the_host_counts():
    with pytest.raises(ValueError, match="clients"):
        network.benign_traffic(1.0, 1.0, clients=201)
    with pytest.raises(ValueError, match="servers"):
        network.benign_traffic(1.0, 1.0, servers=41)


def test_dns_wire_format_matches_rfc_1035():
    query = network.dns_query(0x1234, "www.example.test")
    # Header: ID, flags RD, QDCOUNT 1; then 3www7example4test0, QTYPE A, QCLASS IN.
    assert query == bytes.fromhex("123401000001000000000000") + (
        b"\x03www\x07example\x04test\x00" + bytes.fromhex("00010001")
    )
    response = network.dns_response(0x1234, "www.example.test", ["203.0.113.10"], ttl=60)
    assert response[:4] == bytes.fromhex("12348180")
    assert response[-16:] == bytes.fromhex("c00c000100010000003c0004cb00710a")
    assert len(network.dns_response(1, "example.test", [])) == 12 + 14 + 4


def test_dns_wire_rejects_names_outside_example_test_and_wide_ids():
    with pytest.raises(ValueError, match="16 bits"):
        network.dns_query(0x10000, "example.test")
    with pytest.raises(TypeError, match="name"):
        network.dns_query(1, None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="under it"):
        network.dns_query(1, "www.example.com")
    with pytest.raises(ValueError, match="label"):
        network.dns_query(1, "bad_label.example.test")
    with pytest.raises(ValueError, match="documentation"):
        network.dns_response(1, "example.test", ["8.8.8.8"])


def test_spoofed_sources_never_impersonate_the_victim():
    # 5000 draws from 762 documentation hosts would hit the victim about 6 times.
    flood = network.syn_flood_traffic(
        "203.0.113.10", duration=5.0, rate=1000.0, responses=False, seed=9
    )
    assert len(flood) > 4000
    assert all(packet.src != "203.0.113.10" for packet in flood.packets)
