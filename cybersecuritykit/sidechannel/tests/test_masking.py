"""Tests for second-order attacks on masking and the ISW probing model."""

import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sc = csk.sidechannel
KEY = bytes(range(16))


@pytest.fixture(scope="module")
def masked():
    return sc.aes_power_traces(KEY, 2000, noise=0.3, masked=True, seed=4)


def test_second_order_cpa_breaks_first_order_masking(masked):
    assert sc.second_order_cpa(masked, 2).key_byte == KEY[2]
    assert sc.second_order_cpa(masked, 2, points=(2, 18)).key_byte == KEY[2]


def test_second_order_points_are_validated(masked):
    with pytest.raises(ValueError, match="inside the trace"):
        sc.second_order_cpa(masked, 0, points=(0, 999))
    with pytest.raises(ValueError, match="different"):
        sc.second_order_cpa(masked, 0, points=(3, 3))
    with pytest.raises(ValueError):
        sc.second_order_cpa(masked, 16)


@given(st.integers(0, 1), st.integers(2, 5), st.integers(0, 2**32))
def test_boolean_shares_recombine(value, shares, seed):
    s = sc.boolean_shares(value, shares, seed=seed)
    assert len(s) == shares and sum(s) % 2 == value


@pytest.mark.parametrize("shares", [2, 3])
def test_isw_and_is_correct(shares):
    for a, b, seed in itertools.product((0, 1), (0, 1), range(4)):
        x = sc.boolean_shares(a, shares, seed=seed)
        y = sc.boolean_shares(b, shares, seed=seed + 10)
        out = sc.isw_and(x, y, seed=seed)
        assert len(out) == shares and sum(out) % 2 == a & b


@pytest.mark.parametrize(("shares", "probes"), [(2, 1), (3, 1), (3, 2)])
def test_isw_is_secure_against_shares_minus_one_probes(shares, probes):
    result = sc.probing_check("isw", shares, probes)
    assert result.secure and result.leaking_set == () and result.probe_sets > 0


def test_isw_falls_to_as_many_probes_as_shares():
    result = sc.probing_check("isw", 2, 2)
    assert not result.secure and len(result.leaking_set) == 2


@pytest.mark.parametrize("shares", [2, 3])
def test_naive_gadget_leaks_one_probe(shares):
    result = sc.probing_check("naive", shares, 1)
    assert not result.secure and result.gadget == "naive" and result.probes == 1
    assert result.leaking_set[0].startswith("b0^b1")


def test_probing_inputs_are_validated():
    with pytest.raises(ValueError, match="one of"):
        sc.probing_check("xor", 2, 1)
    with pytest.raises(ValueError, match="2 or 3"):
        sc.probing_check("isw", 4, 1)
    with pytest.raises(ValueError):
        sc.probing_check("isw", 1, 1)
    with pytest.raises(ValueError, match="number of wires"):
        sc.probing_check("naive", 2, 99)
    with pytest.raises(ValueError, match="bit"):
        sc.boolean_shares(2, 2)
    with pytest.raises(ValueError, match="at least two"):
        sc.isw_and((1,), (1,))
    with pytest.raises(ValueError, match="bits"):
        sc.isw_and((0, 2), (0, 1))
    with pytest.raises(ValueError, match="same number"):
        sc.isw_and((0, 1), (0, 1, 1))
    assert sc.GADGETS == ("isw", "naive")
