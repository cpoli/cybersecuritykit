"""DNS cache poisoning and the Kaminsky attack, through the public network API."""

import pytest

import cybersecuritykit as csk

network = csk.network
WEEK = 7 * 86400


def test_guess_space_is_the_transaction_id_times_the_source_port():
    plain = network.dns_cache_poisoning(seed=1)
    assert plain.space == 2**16
    randomized = network.dns_cache_poisoning(randomize_ports=True, seed=1)
    # RFC 5452: ephemeral ports 1024-65535 add almost 16 bits.
    assert randomized.space == 2**16 * 64512


def test_the_classic_race_waits_for_the_ttl():
    result = network.dns_cache_poisoning(method="classic", ttl=86400, duration=WEEK, seed=1)
    assert result.races == 8
    assert not result.success
    assert result.races_to_success is None and result.time_to_success is None
    assert result.target == "www.example.test"


def test_kaminsky_races_on_every_fresh_name_and_wins_in_minutes():
    result = network.dns_cache_poisoning(
        method="kaminsky", spoofs=100, query_rate=10.0, duration=3600.0, seed=1
    )
    assert result.success
    assert result.time_to_success < 600
    assert abs(result.time_to_success - (result.races_to_success - 1) / 10.0) < 1e-10
    # The forged referral claims the whole zone, not one name.
    assert result.target == "example.test"


def test_mean_races_to_success_is_space_over_spoofs():
    runs = [
        network.dns_cache_poisoning(
            spoofs=200, query_rate=100.0, duration=1e6, seed=s
        ).races_to_success
        for s in range(60)
    ]
    expected = network.dns_cache_poisoning(spoofs=200).expected_races
    assert expected == 2**16 / 200
    assert 0.7 * expected < sum(runs) / len(runs) < 1.3 * expected


def test_source_port_randomization_defeats_the_same_attack():
    result = network.dns_cache_poisoning(
        spoofs=100, query_rate=10.0, duration=3600.0, randomize_ports=True, seed=1
    )
    assert not result.success
    assert result.expected_races > 4e7


def test_seeded():
    a = network.dns_cache_poisoning(duration=600.0, seed=4)
    assert a == network.dns_cache_poisoning(duration=600.0, seed=4)


def test_dns_validation():
    with pytest.raises(ValueError, match="method"):
        network.dns_cache_poisoning(method="birthday")
    with pytest.raises(ValueError, match="spoofs"):
        network.dns_cache_poisoning(spoofs=0)
    with pytest.raises(ValueError, match="ttl"):
        network.dns_cache_poisoning(ttl=0.0)
    with pytest.raises(ValueError, match="query_rate"):
        network.dns_cache_poisoning(query_rate=0.0)
