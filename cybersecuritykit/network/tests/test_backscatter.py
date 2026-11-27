"""Backscatter analysis with a network telescope, through the public network API."""

import math

import pytest

import cybersecuritykit as csk

network = csk.network


def test_a_whole_address_space_telescope_sees_every_reply():
    result = network.backscatter(attack_rate=50.0, duration=10.0, telescope_bits=0, seed=1)
    assert result.sent == 500
    assert result.observed == 500
    assert result.estimated_rate == 50.0
    assert result.relative_error == 0.0


def test_a_slash_8_sees_one_reply_in_256_and_scales_back_up():
    # Moore, Voelker and Savage (2001): R' = 2^32 / n * observed rate, with
    # n = 2^24 addresses for a /8 telescope.
    result = network.backscatter(attack_rate=2000.0, duration=120.0, telescope_bits=8, seed=2)
    expected = result.sent / 256
    assert abs(result.observed - expected) < 4 * math.sqrt(expected)
    assert result.estimated_rate == result.observed * 256 / 120.0
    assert result.relative_error == abs(result.estimated_rate - 2000.0) / 2000.0
    assert result.relative_error < 0.15


def test_smaller_telescopes_estimate_worse():
    def mean_error(bits):
        return (
            sum(
                network.backscatter(
                    attack_rate=500.0, duration=60.0, telescope_bits=bits, seed=s
                ).relative_error
                for s in range(20)
            )
            / 20
        )

    assert mean_error(4) < mean_error(8) < mean_error(12)


def test_seeded():
    assert network.backscatter(seed=3) == network.backscatter(seed=3)


def test_backscatter_validation():
    with pytest.raises(ValueError, match="telescope_bits"):
        network.backscatter(telescope_bits=25)
    with pytest.raises(ValueError, match="attack_rate"):
        network.backscatter(attack_rate=0.0)
    with pytest.raises(ValueError, match="duration"):
        network.backscatter(duration=-1.0)
    with pytest.raises(ValueError, match="reply"):
        network.backscatter(reply=2.0)
