"""Dinur and Nissim's reconstruction attack (2003)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

privacy = csk.privacy

BITS = (1, 0, 1, 1, 0, 0, 1, 0)


def test_exact_answers_reveal_the_database():
    result = privacy.reconstruction_attack(BITS, noise=0)
    assert result.candidate == BITS
    assert result.errors == 0
    assert result.queries == 2**8
    assert result.bound == 0


def test_release_answers_lie_within_the_noise():
    release = privacy.noisy_subset_sums(BITS, noise=2, seed=4)
    assert len(release.queries) == 256 == len(release.answers)
    for mask, answer in zip(release.queries, release.answers, strict=True):
        exact = sum(b for i, b in enumerate(BITS) if mask >> i & 1)
        assert abs(answer - exact) <= 2
    assert release == privacy.noisy_subset_sums(BITS, noise=2, seed=4)
    few = privacy.noisy_subset_sums(BITS, noise=1, count=10, seed=4)
    assert len(few.queries) == 10
    assert all(0 <= q < 256 for q in few.queries)


@settings(max_examples=30, deadline=None)
@given(st.lists(st.integers(0, 1), min_size=1, max_size=7), st.integers(0, 3), st.integers(0, 99))
def test_all_queries_bound_errors_by_four_e(bits, noise, seed):
    # Dinur-Nissim (2003): any candidate consistent with all 2^n answers is within 4E.
    result = privacy.reconstruction_attack(bits, noise=noise, seed=seed)
    assert result.errors <= 4 * noise
    assert result.bound == 4 * noise
    assert len(result.candidate) == len(bits)


def test_random_queries_reconstruct_with_small_noise():
    bits = tuple((i * 7) % 3 == 0 for i in range(12))
    bits = tuple(int(b) for b in bits)
    result = privacy.reconstruction_attack(bits, noise=1, count=300, seed=8)
    assert result.queries == 300
    assert result.errors <= 2


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.noisy_subset_sums((), noise=0), ValueError),
        (lambda: privacy.noisy_subset_sums((2,), noise=0), ValueError),
        (lambda: privacy.noisy_subset_sums((True,), noise=0), TypeError),
        (lambda: privacy.noisy_subset_sums((1,) * 17, noise=0), ValueError),
        (lambda: privacy.noisy_subset_sums((1,), noise=-1), ValueError),
        (lambda: privacy.noisy_subset_sums((1,), noise=0, count=0), ValueError),
        (lambda: privacy.reconstruction_attack((1,), noise=0, seed=1.5), TypeError),
    ],
)
def test_reconstruction_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
