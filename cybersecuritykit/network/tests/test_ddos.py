"""Capacity planning for an anycast DNS service under a botnet flood, through the public API."""

import pytest

import cybersecuritykit as csk

network = csk.network


def test_a_service_with_headroom_answers_everything_without_retries():
    result = network.ddos_capacity(bots=1000, rate_per_bot=10.0, legit=50_000.0,
                                   site_capacity=100_000.0, sites=2)  # fmt: skip
    assert result.attack == 10_000.0
    assert result.capacity == 200_000.0
    assert result.served == 1.0 and result.resolved == 1.0
    assert result.legit_load == 50_000.0 and result.retry_multiplier == 1.0
    assert result.sites_needed == 1


def test_overload_without_retries_serves_capacity_over_offered_load():
    result = network.ddos_capacity(bots=10_000, rate_per_bot=10.0, legit=100_000.0,
                                   site_capacity=50_000.0, sites=2, retries=0)  # fmt: skip
    # 100,000 qps capacity against 200,000 offered: half of everything is answered.
    assert abs(result.served - 0.5) < 1e-12
    assert abs(result.resolved - 0.5) < 1e-12
    assert result.sites_needed == 4


def test_retries_add_legitimate_load_and_the_fixed_point_balances():
    result = network.ddos_capacity(bots=10_000, rate_per_bot=10.0, legit=100_000.0,
                                   site_capacity=50_000.0, sites=2, retries=3)  # fmt: skip
    f = 1 - result.served
    # Independent check of the fixed point: s = C / (A + L * (1 + f + f^2 + f^3)).
    load = 100_000.0 * (1 + f + f**2 + f**3)
    assert abs(result.legit_load - load) < 1e-6
    assert abs(result.served - 100_000.0 / (100_000.0 + load)) < 1e-9
    assert abs(result.resolved - (1 - f**4)) < 1e-9
    assert 1 < result.retry_multiplier < 4
    assert result.served < 0.5 < result.resolved


def test_more_sites_restore_service():
    small = network.ddos_capacity(sites=5)
    big = network.ddos_capacity(sites=small.sites_needed)
    assert small.resolved < 1.0
    assert big.served == 1.0


def test_ddos_validation():
    with pytest.raises(ValueError, match="bots"):
        network.ddos_capacity(bots=-1)
    with pytest.raises(ValueError, match="rate_per_bot"):
        network.ddos_capacity(rate_per_bot=0.0)
    with pytest.raises(ValueError, match="legit"):
        network.ddos_capacity(legit=0.0)
    with pytest.raises(ValueError, match="site_capacity"):
        network.ddos_capacity(site_capacity=0.0)
    with pytest.raises(ValueError, match="sites"):
        network.ddos_capacity(sites=0)
    with pytest.raises(ValueError, match="retries"):
        network.ddos_capacity(retries=-1)
