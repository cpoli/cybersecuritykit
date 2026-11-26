"""The Laplace (2006) and exponential (2007) mechanisms."""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

privacy = csk.privacy


def test_laplace_scale_is_sensitivity_over_epsilon():
    release = privacy.laplace_mechanism(10.0, 2.0, 0.5, seed=1, samples=4)
    assert release.scale == 4.0
    assert release.value == 10.0 and release.epsilon == 0.5
    assert len(release.releases) == 4


def test_laplace_noise_has_the_laplace_moments_and_tail():
    # Lap(b): mean 0, variance 2 b^2, P(|X| > t) = exp(-t / b).
    release = privacy.laplace_mechanism(0.0, 1.0, 1.0, seed=7, samples=20000)
    xs = release.releases
    mean = sum(xs) / len(xs)
    var = sum(x * x for x in xs) / len(xs)
    assert abs(mean) < 0.05
    assert abs(var - 2.0) < 0.15
    tail = sum(abs(x) > 2.0 for x in xs) / len(xs)
    assert abs(tail - math.exp(-2.0)) < 0.015


def test_laplace_is_seeded():
    a = privacy.laplace_mechanism(3.0, 1.0, 1.0, seed=5, samples=3)
    b = privacy.laplace_mechanism(3.0, 1.0, 1.0, seed=5, samples=3)
    c = privacy.laplace_mechanism(3.0, 1.0, 1.0, seed=6, samples=3)
    assert a == b and a != c


def test_laplace_density_ratio_is_bounded_by_e_to_epsilon():
    # Neighbouring counts 0 and 1: p(x | 0) / p(x | 1) <= e^eps for every x.
    eps = 0.7
    for x in (-3.0, -0.2, 0.0, 0.4, 1.0, 5.0):
        ratio = privacy.laplace_density(x, 0.0, 1 / eps) / privacy.laplace_density(x, 1.0, 1 / eps)
        assert ratio <= math.exp(eps) + 1e-12
    assert abs(privacy.laplace_density(0.0, 0.0, 2.0) - 0.25) < 1e-12


def test_exponential_mechanism_probabilities():
    # P(r) proportional to exp(eps u(r) / (2 Delta)), McSherry and Talwar (2007).
    choice = privacy.exponential_mechanism(["a", "b", "c"], [0.0, 1.0, 3.0], 1.0, 2.0, seed=1)
    weights = [math.exp(u) for u in (0.0, 1.0, 3.0)]
    for p, w in zip(choice.probabilities, weights, strict=False):
        assert abs(p - w / sum(weights)) < 1e-12
    assert choice.candidates == ("a", "b", "c") and choice.choices[0] in choice.candidates


def test_exponential_mechanism_samples_follow_the_probabilities():
    choice = privacy.exponential_mechanism(
        ["low", "high"], [0.0, 1.0], 1.0, 2.0, seed=3, samples=5000
    )
    share = choice.choices.count("high") / 5000
    assert abs(share - choice.probabilities[1]) < 0.03


def test_large_scores_do_not_overflow():
    choice = privacy.exponential_mechanism(["x", "y"], [1000.0, 999.0], 1.0, 2.0)
    assert abs(choice.probabilities[0] - 1 / (1 + math.exp(-1))) < 1e-12


@settings(max_examples=50, deadline=None)
@given(
    st.lists(st.floats(-5, 5), min_size=2, max_size=6),
    st.lists(st.floats(-1, 1), min_size=6, max_size=6),
    st.floats(0.1, 3.0),
)
def test_exponential_mechanism_is_epsilon_dp(scores, shifts, eps):
    # Neighbouring datasets move every score by at most Delta = 1.
    names = [str(i) for i in range(len(scores))]
    near = [u + s for u, s in zip(scores, shifts, strict=False)]
    p = privacy.exponential_mechanism(names, scores, 1.0, eps).probabilities
    q = privacy.exponential_mechanism(names, near, 1.0, eps).probabilities
    for a, b in zip(p, q, strict=False):
        assert a <= math.exp(eps) * b * (1 + 1e-9)


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.laplace_mechanism(0.0, 0.0, 1.0), ValueError),
        (lambda: privacy.laplace_mechanism(0.0, 1.0, -1.0), ValueError),
        (lambda: privacy.laplace_mechanism(0.0, 1.0, 1.0, samples=0), ValueError),
        (lambda: privacy.laplace_mechanism("0", 1.0, 1.0), TypeError),
        (lambda: privacy.laplace_mechanism(0.0, 1.0, 1.0, seed=1.5), TypeError),
        (lambda: privacy.laplace_density(0.0, 0.0, 0.0), ValueError),
        (lambda: privacy.laplace_density("0", 0.0, 1.0), TypeError),
        (lambda: privacy.exponential_mechanism([], [], 1.0, 1.0), ValueError),
        (lambda: privacy.exponential_mechanism(["a"], [1.0, 2.0], 1.0, 1.0), ValueError),
        (lambda: privacy.exponential_mechanism(["a"], [1.0], 0.0, 1.0), ValueError),
        (lambda: privacy.exponential_mechanism(["a"], ["1"], 1.0, 1.0), TypeError),
    ],
)
def test_mechanisms_reject_bad_input(call, error):
    with pytest.raises(error):
        call()
