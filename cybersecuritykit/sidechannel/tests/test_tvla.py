"""Tests for fixed-versus-random leakage assessment."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
KEY = bytes(range(16))


def test_unmasked_device_fails_tvla():
    fixed = sc.aes_power_traces(KEY, 200, fixed=bytes(16), seed=1)
    result = sc.tvla(fixed, sc.aes_power_traces(KEY, 200, seed=2))
    assert result.leaks and result.max_abs_t > 4.5 and len(result.t) == fixed.samples
    assert all(abs(t) < 4.5 for t in result.t[sc.LEAK_SAMPLES :])


def test_masked_device_passes_first_order_tvla():
    fixed = sc.aes_power_traces(KEY, 2000, fixed=bytes(16), masked=True, seed=1)
    result = sc.tvla(fixed, sc.aes_power_traces(KEY, 2000, masked=True, seed=2))
    assert not result.leaks and result.threshold == sc.TVLA_THRESHOLD


def test_identical_noiseless_sets_give_zero():
    a = sc.aes_power_traces(KEY, 3, noise=0, fixed=bytes(16), extra_samples=0)
    assert sc.tvla(a, a, threshold=1).t == (0.0,) * 32


def test_tvla_inputs_are_validated():
    a = sc.aes_power_traces(KEY, 3)
    with pytest.raises(TypeError):
        sc.tvla(a, [[1.0]])
    with pytest.raises(ValueError, match="two traces"):
        sc.tvla(a, a.head(1))
    with pytest.raises(ValueError, match="same number"):
        sc.tvla(a, sc.aes_power_traces(KEY, 3, extra_samples=0))
    with pytest.raises(ValueError):
        sc.tvla(a, a, threshold=0)
