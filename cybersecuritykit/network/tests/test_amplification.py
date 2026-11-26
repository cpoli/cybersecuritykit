"""Rossow's bandwidth amplification factors and reflection attacks, through the public API."""

import pytest

import cybersecuritykit as csk

network = csk.network


def test_published_factors_match_rossow_2014():
    # Rossow, NDSS 2014, Table 2 (BAF over all amplifiers), as reprinted by US-CERT TA14-017A.
    factors = network.AMPLIFICATION_FACTORS
    assert factors["ntp"] == 556.9
    assert factors["chargen"] == 358.8
    assert factors["qotd"] == 140.3
    assert factors["ssdp"] == 30.8
    assert factors["snmp"] == 6.3
    assert max(factors, key=factors.__getitem__) == "ntp"
    with pytest.raises(TypeError):
        factors["ntp"] = 1.0  # type: ignore[index]


def test_factor_is_response_payload_over_request_payload():
    result = network.bandwidth_amplification("qotd", 1, 140)
    assert result.factor == 140.0
    assert (result.request_bytes, result.response_bytes) == (1, 140)


def test_a_dns_response_with_many_records_amplifies_its_query():
    small = network.dns_amplification(records=1)
    # Query: 12-byte header + name "big.example.test" (18 bytes) + 4 = 34; each A record adds 16.
    assert small.request_bytes == 34
    assert small.response_bytes == 34 + 16
    big = network.dns_amplification(records=60)
    assert big.response_bytes == 34 + 60 * 16
    assert abs(big.factor - 994 / 34) < 1e-12
    assert big.factor > 28.7  # beyond Rossow's mean open-resolver BAF


def test_reflection_multiplies_the_uplink_and_spreads_it_over_reflectors():
    result = network.reflection_attack("ntp", uplink=1e6, reflectors=1000)
    assert abs(result.victim_bandwidth - 556.9e6) < 1e-3
    assert abs(result.per_reflector - 556.9e3) < 1e-6
    assert result.factor == 556.9
    custom = network.reflection_attack(network.dns_amplification(records=60), uplink=2e6)
    assert custom.protocol == "dns"
    assert abs(custom.victim_bandwidth - 2e6 * 994 / 34) < 1e-6


def test_amplification_validation():
    with pytest.raises(ValueError, match="protocol"):
        network.reflection_attack("smtp")
    with pytest.raises(ValueError, match="request_bytes"):
        network.bandwidth_amplification("dns", 0, 10)
    with pytest.raises(ValueError, match="response_bytes"):
        network.bandwidth_amplification("dns", 1, -1)
    with pytest.raises(ValueError, match="records"):
        network.dns_amplification(records=0)
    with pytest.raises(ValueError, match="records"):
        network.dns_amplification(records=256)
    with pytest.raises(ValueError, match="uplink"):
        network.reflection_attack("dns", uplink=0.0)
    with pytest.raises(ValueError, match="reflectors"):
        network.reflection_attack("dns", reflectors=0)
