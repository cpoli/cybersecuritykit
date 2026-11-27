"""Tests for Bernstein's cache-timing attack."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
SECRET = bytes(range(16))


def test_bernstein_ranks_the_true_key_bytes_first():
    result = sc.bernstein_attack(
        sc.cache_timing_device(bytes(16), seed=1),
        bytes(16),
        sc.cache_timing_device(SECRET, seed=2),
        measurements=8192,
    )
    assert result.key == SECRET and result.measurements == 8192
    assert result.ranks(SECRET) == (0,) * 16 and len(result.guesses) == 16


def test_a_different_machine_model_defeats_the_profile():
    result = sc.bernstein_attack(
        sc.cache_timing_device(bytes(16), machine=1, seed=1),
        bytes(16),
        sc.cache_timing_device(SECRET, machine=2, seed=2),
        measurements=4096,
    )
    assert result.key != SECRET


def test_device_timings_depend_only_on_plaintext_xor_key():
    a = sc.cache_timing_device(bytes(16), noise=0)
    b = sc.cache_timing_device(bytes([7]) * 16, noise=0)
    assert a(bytes([7]) * 16) == b(bytes(16))


def test_profile_has_zero_for_unseen_values():
    profile = sc.timing_profile(sc.cache_timing_device(bytes(16)), 2)
    assert 254 <= sum(v == 0.0 for v in profile[0]) < 256


def test_cache_inputs_are_validated():
    device = sc.cache_timing_device(bytes(16))
    with pytest.raises(ValueError, match="16-byte block"):
        device(b"x")
    with pytest.raises(ValueError):
        sc.timing_profile(device, 0)
    with pytest.raises(ValueError):
        sc.bernstein_attack(device, b"k", device)
    with pytest.raises(ValueError):
        sc.cache_timing_device(bytes(16), noise=-1)
