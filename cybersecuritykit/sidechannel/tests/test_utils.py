"""Tests for the statistics and Montgomery helpers."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cybersecuritykit.sidechannel.utils.montgomery import (
    from_montgomery,
    montgomery_power,
    to_montgomery,
)
from cybersecuritykit.sidechannel.utils.noise import check_noise
from cybersecuritykit.sidechannel.utils.statistics import inverse, pearson, welch_t


def test_pearson_of_a_constant_is_zero():
    assert pearson([1.0, 1.0], [1.0, 2.0]) == 0.0
    assert abs(pearson([1.0, 2.0, 3.0], [2.0, 4.0, 6.0]) - 1) < 1e-10


def test_welch_t_detects_a_shift():
    assert welch_t([1.0, 2.0, 3.0], [1.0, 2.0, 3.0]) == 0.0
    assert welch_t([1.0, 1.0], [1.0, 1.0]) == 0.0
    assert welch_t([5.0, 6.0, 7.0], [1.0, 2.0, 3.0]) > 4


def test_inverse_and_singular_matrices():
    inv = inverse([[0.0, 2.0], [1.0, 0.0]])
    assert inv == [[0.0, 1.0], [0.5, 0.0]]
    with pytest.raises(ValueError, match="singular"):
        inverse([[1.0, 2.0], [2.0, 4.0]])


@given(st.integers(2, 10**6), st.integers(1, 2**64))
def test_montgomery_power_matches_pow(base, exponent):
    n = 1000003
    value, ops, _ = montgomery_power(to_montgomery(base % n, n), exponent, n)
    assert from_montgomery(value, n) == pow(base, exponent, n)
    assert ops.count("S") == exponent.bit_length() - 1


def test_noise_must_be_nonnegative():
    check_noise(0)
    with pytest.raises(ValueError):
        check_noise(-0.5)
    with pytest.raises(TypeError):
        check_noise(True)
