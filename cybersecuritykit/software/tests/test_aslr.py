"""ASLR and its brute-force defeat (Shacham et al. 2004)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_zero_bits_falls_on_the_first_guess():
    result = software.aslr_brute_force(0)
    assert (result.attempts, result.success, result.libc_base) == (1, True, 0x4000)


def test_fork_server_guess_count_equals_slide_plus_one():
    result = software.aslr_brute_force(6, seed=5)
    mitigations = software.Mitigations(wx=True, aslr_bits=6)
    layout = software.run(software.fingerd_target(), mitigations=mitigations, seed=5).layout
    assert result.success and result.libc_base == layout.libc_base
    assert result.attempts == (layout.libc_base - software.LIBC_BASE) // 16 + 1


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 6), st.integers(0, 2**16), st.booleans())
def test_attempts_never_exceed_the_cap(bits, seed, rerandomize):
    result = software.aslr_brute_force(bits, seed, rerandomize)
    assert 1 <= result.attempts <= (16 if rerandomize else 1) * 2**bits
    assert result.success or result.attempts == 16 * 2**bits


def test_mean_attempts_match_the_expected_cost():
    seeds = range(200)
    fork = sum(software.aslr_brute_force(4, s).attempts for s in seeds) / 200
    rerandomized = sum(software.aslr_brute_force(4, s, True).attempts for s in seeds) / 200
    assert software.expected_attempts(4) == 8.5
    assert software.expected_attempts(4, rerandomize=True) == 16
    assert abs(fork - 8.5) < 1.5
    assert abs(rerandomized - 16) < 3


def test_a_small_cap_can_fail():
    result = software.aslr_brute_force(8, seed=3, rerandomize=True, max_attempts=1)
    assert result.attempts == 1 and not result.success and result.libc_base is None


def test_aslr_inputs_are_validated():
    with pytest.raises(ValueError, match="bits must be at most 8"):
        software.aslr_brute_force(9)
    with pytest.raises(ValueError, match="max_attempts must be an integer >= 1"):
        software.aslr_brute_force(4, max_attempts=0)
    with pytest.raises(TypeError, match="rerandomize must be a bool"):
        software.expected_attempts(4, rerandomize=1)
    with pytest.raises(TypeError, match="rerandomize must be a bool"):
        software.aslr_brute_force(4, rerandomize="yes")
