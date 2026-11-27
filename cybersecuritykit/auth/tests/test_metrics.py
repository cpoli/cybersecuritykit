"""Bonneau's guessing metrics and Wang et al.'s Zipf fit."""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

auth = csk.auth


@settings(max_examples=25, deadline=None)
@given(st.integers(1, 10))
def test_every_metric_gives_k_bits_for_a_uniform_distribution_over_2_to_the_k(k):
    counts = [3] * 2**k
    assert abs(auth.shannon_entropy(counts) - k) < 1e-10
    assert abs(auth.min_entropy(counts) - k) < 1e-10
    assert abs(auth.success_rate_bits(counts, 1) - k) < 1e-10
    assert abs(auth.guesswork_bits(counts, 0.5) - k) < 1e-10
    assert abs(auth.guesswork_bits(counts, 1.0) - k) < 1e-10


def test_skewed_distributions_separate_the_metrics():
    counts = [50] + [1] * 50
    shannon = auth.shannon_entropy(counts)
    assert abs(auth.min_entropy(counts) - 1) < 1e-10
    assert auth.min_entropy(counts) < auth.guesswork_bits(counts, 0.555) < shannon
    # Half the mass is on one password: one guess wins half the time.
    assert abs(auth.success_rate_bits(counts, 1) - 1) < 1e-10


def test_guesswork_matches_its_definition_on_a_small_case():
    # p = (0.5, 0.25, 0.25); alpha = 0.6 needs mu = 2 guesses covering lambda = 0.75.
    lam, mu = 0.75, 2
    g = (1 - lam) * mu + (1 * 0.5 + 2 * 0.25)
    expected = math.log2(2 * g / lam - 1) + math.log2(1 / (2 - lam))
    assert abs(auth.guesswork_bits([2, 1, 1], 0.6) - expected) < 1e-10


def test_guessing_metrics_summarise_a_corpus():
    corpus = auth.synthetic_corpus(3000, seed=3)
    m = auth.guessing_metrics(corpus, alpha=0.25, beta=10)
    assert m.samples == 3000 and m.alpha == 0.25 and m.beta == 10
    assert m.min_entropy < m.success_rate < m.shannon
    assert m.min_entropy < m.guesswork < m.shannon


def test_metrics_reject_bad_arguments():
    for bad in ([], [0, 1], [1.5]):
        with pytest.raises((ValueError, TypeError)):
            auth.shannon_entropy(bad)
    with pytest.raises(ValueError):
        auth.success_rate_bits([1, 1], 0)
    with pytest.raises(ValueError):
        auth.guesswork_bits([1, 1], 0.0)
    with pytest.raises(ValueError):
        auth.guessing_metrics([])


def test_zipf_fit_recovers_the_exponent_of_an_exact_power_law():
    counts = [round(10**6 * r**-0.8) for r in range(1, 200)]
    fit = auth.zipf_fit(counts)
    assert abs(fit.exponent - 0.8) < 1e-3 and fit.r_squared > 0.9999
    assert abs(fit.constant - 10**6) / 10**6 < 1e-2 and fit.ranks == 199


def test_zipf_fit_on_a_synthetic_corpus_and_min_count():
    from collections import Counter

    counts = Counter(auth.synthetic_corpus(5000, exponent=1.0, seed=4)).values()
    fit = auth.zipf_fit(counts, min_count=3)
    assert 0.3 < fit.exponent < 1.5 and fit.r_squared > 0.8
    assert fit.ranks == sum(c >= 3 for c in counts)


def test_zipf_fit_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.zipf_fit([5])
    with pytest.raises(ValueError):
        auth.zipf_fit([5, 4, 1], min_count=5)
    with pytest.raises(ValueError):
        auth.zipf_fit([3, 3, 3])
