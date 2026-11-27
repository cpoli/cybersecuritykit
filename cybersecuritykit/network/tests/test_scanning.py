"""Nmap-style port scans of simulated stacks, through the public API of cybersecuritykit.network."""

import pytest

import cybersecuritykit as csk

network = csk.network
PORTS = (21, 22, 25, 80, 443)


def host(style="rfc793"):
    return network.HostStack("203.0.113.10", open_ports=(22, 80), filtered_ports=(25,), style=style)


def states(result):
    return dict(result.states)


def test_connect_and_syn_scans_separate_open_closed_and_filtered():
    for kind in ("connect", "syn"):
        result = network.port_scan(host(), PORTS, kind=kind, seed=1)
        assert states(result) == {
            21: "closed",
            22: "open",
            25: "filtered",
            80: "open",
            443: "closed",
        }


def test_only_the_connect_scan_reaches_the_application_log():
    assert network.port_scan(host(), PORTS, kind="connect", seed=1).logged == 2
    assert network.port_scan(host(), PORTS, kind="syn", seed=1).logged == 0


def test_fin_xmas_and_null_probes_rely_on_rfc_793():
    # RFC 793: a closed port answers any segment without RST with RST; an
    # open port silently drops one without SYN, RST or ACK.
    expected = {21: "closed", 22: "open|filtered", 25: "open|filtered", 80: "open|filtered"}
    for kind in ("fin", "xmas", "null"):
        assert states(network.port_scan(host(), (21, 22, 25, 80), kind=kind, seed=1)) == expected


def test_stacks_that_ignore_rfc_793_look_entirely_closed():
    result = network.port_scan(host("windows"), (21, 22, 25), kind="fin", seed=1)
    assert states(result) == {21: "closed", 22: "closed", 25: "open|filtered"}


def test_ack_scan_maps_the_filter_not_the_services():
    result = network.port_scan(host(), (22, 25, 443), kind="ack", seed=1)
    assert states(result) == {22: "unfiltered", 25: "filtered", 443: "unfiltered"}


def test_probe_flags_and_trace():
    flags = {"connect": "S", "syn": "S", "fin": "F", "xmas": "FPU", "null": "", "ack": "A"}
    for kind, flag in flags.items():
        result = network.port_scan(host(), PORTS, kind=kind, seed=3)
        probes = [p for p in result.traffic.packets if p.dst == "203.0.113.10"]
        assert {p.flags for p in probes[: len(PORTS)]} >= {flag}
        assert result.probes == len(PORTS)
        assert set(result.traffic.labels) == {"port_scan"}
    connect = network.port_scan(host(), PORTS, kind="connect", seed=3)
    syn = network.port_scan(host(), PORTS, kind="syn", seed=3)
    # connect completes the handshake (ACK) where SYN scan resets.
    assert len(connect.traffic) == len(syn.traffic)
    assert "A" in {p.flags for p in connect.traffic.packets}
    assert "A" not in {p.flags for p in syn.traffic.packets}


def test_port_order_is_shuffled_and_seeded():
    ports = tuple(range(1, 41))
    a = network.port_scan(host(), ports, seed=1)
    assert a == network.port_scan(host(), ports, seed=1)
    order = [p.dport for p in a.traffic.packets if p.dst == "203.0.113.10" and p.flags == "S"]
    assert sorted(order) == list(ports)
    assert order != list(ports)


def test_scan_validation():
    with pytest.raises(ValueError, match="kind"):
        network.port_scan(host(), PORTS, kind="maimon")
    with pytest.raises(TypeError, match="host"):
        network.port_scan("203.0.113.10", PORTS)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="ports"):
        network.port_scan(host(), ())
    with pytest.raises(ValueError, match="style"):
        network.HostStack("203.0.113.10", style="bsd")
    with pytest.raises(ValueError, match="both"):
        network.HostStack("203.0.113.10", open_ports=(22,), filtered_ports=(22,))
    with pytest.raises(ValueError, match="open_ports"):
        network.HostStack("203.0.113.10", open_ports=(70000,))
