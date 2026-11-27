"""LFSRs and the Berlekamp-Massey algorithm, through the public API."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric


def test_primitive_lfsr_has_period_fifteen():
    # 1 + x^3 + x^4 is primitive, so every nonzero 4-bit state cycles with period 15.
    bits = sym.lfsr_sequence((0, 0, 1, 1), (1, 0, 0, 0), 45)
    assert bits[:15] == bits[15:30] == bits[30:]
    assert bits[:4] == (1, 0, 0, 0)
    assert sum(bits[:15]) == 8  # an m-sequence has 2^(L-1) ones per period
    assert bits[:15] == (1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1)


def test_berlekamp_massey_recovers_the_register_from_2l_bits():
    bits = sym.lfsr_sequence((0, 0, 1, 1), (1, 0, 0, 0), 8)
    result = sym.berlekamp_massey(bits)
    assert result.linear_complexity == 4
    assert result.connection == (1, 0, 0, 1, 1)
    assert result.profile[-1] == 4
    assert len(result.profile) == 8


def test_linear_complexity_edge_cases():
    assert sym.berlekamp_massey((0, 0, 0)).linear_complexity == 0
    assert sym.berlekamp_massey((0, 0, 0)).connection == (1,)
    assert sym.berlekamp_massey(()).profile == ()
    # A single one at the end needs a register as long as the sequence.
    assert sym.berlekamp_massey((0, 0, 0, 0, 1)).linear_complexity == 5
    assert sym.berlekamp_massey((1, 1, 1, 1)).connection == (1, 1)


@given(st.lists(st.integers(0, 1), max_size=40))
def test_returned_register_regenerates_the_sequence(bits):
    result = sym.berlekamp_massey(bits)
    L = result.linear_complexity
    assert 0 <= L <= len(bits)
    assert list(result.profile) == sorted(result.profile)
    if L:
        assert sym.lfsr_sequence(result.connection[1:], bits[:L], len(bits)) == tuple(bits)


def test_lfsr_rejects_bad_inputs():
    with pytest.raises(ValueError, match="same length"):
        sym.lfsr_sequence((1, 1), (1,), 4)
    with pytest.raises(ValueError, match="bits"):
        sym.lfsr_sequence((1, 2), (1, 0), 4)
    with pytest.raises(ValueError, match="at least one"):
        sym.lfsr_sequence((), (), 4)
    with pytest.raises(ValueError):
        sym.lfsr_sequence((1,), (1,), -1)
    with pytest.raises(ValueError, match="bits"):
        sym.berlekamp_massey((0, 3))
