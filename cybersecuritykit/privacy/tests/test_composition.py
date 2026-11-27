"""Basic and advanced composition (Dwork, Rothblum and Vadhan, 2010)."""

import math

import pytest

import cybersecuritykit as csk

privacy = csk.privacy


def test_basic_composition_adds_budgets():
    budget = privacy.basic_composition([0.5, 0.25, 0.25], [1e-6, 0.0, 1e-6])
    assert abs(budget.epsilon - 1.0) < 1e-12 and abs(budget.delta - 2e-6) < 1e-18
    assert privacy.basic_composition([0.1] * 3).delta == 0.0


def test_advanced_composition_formula():
    # eps' = sqrt(2 k ln(1/delta')) eps + k eps (e^eps - 1); delta = k delta + delta'.
    budget = privacy.advanced_composition(0.1, 1e-7, 100, 1e-5)
    expected = math.sqrt(200 * math.log(1e5)) * 0.1 + 100 * 0.1 * math.expm1(0.1)
    assert abs(budget.epsilon - expected) < 1e-12
    assert abs(budget.delta - (100 * 1e-7 + 1e-5)) < 1e-15


def test_advanced_beats_basic_for_many_small_steps():
    k, eps = 1000, 0.01
    assert privacy.advanced_composition(eps, 0.0, k, 1e-6).epsilon < k * eps / 2
    # ... but not for a single step.
    assert privacy.advanced_composition(eps, 0.0, 1, 1e-6).epsilon > eps


def test_privacy_loss_of_composed_laplace_releases_concentrates():
    loss = privacy.privacy_loss_samples(0.1, 400, seed=2, samples=2000)
    assert loss.epsilon == 0.1 and loss.k == 400 and len(loss.losses) == 2000
    assert all(abs(x) <= 400 * 0.1 + 1e-9 for x in loss.losses)
    # Mean loss per step is eps + e^-eps - 1 for Laplace on neighbouring counts.
    assert abs(loss.mean - 400 * (0.1 + math.exp(-0.1) - 1)) < 0.2
    bound = privacy.advanced_composition(0.1, 0.0, 400, 1e-3).epsilon
    assert sum(x > bound for x in loss.losses) / 2000 <= 1e-3 + 0.002
    assert max(loss.losses) < 400 * 0.1 / 2


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.basic_composition([]), ValueError),
        (lambda: privacy.basic_composition([0.1], [0.0, 0.0]), ValueError),
        (lambda: privacy.basic_composition([-0.1]), ValueError),
        (lambda: privacy.basic_composition(["0.1"]), TypeError),
        (lambda: privacy.basic_composition([0.1], [2.0]), ValueError),
        (lambda: privacy.advanced_composition(0.1, 0.0, 0, 1e-5), ValueError),
        (lambda: privacy.advanced_composition(0.1, 0.0, 5, 0.0), ValueError),
        (lambda: privacy.advanced_composition(0.1, 0.0, 5, 1.0), ValueError),
        (lambda: privacy.privacy_loss_samples(0.1, 5, samples=0), ValueError),
    ],
)
def test_composition_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
