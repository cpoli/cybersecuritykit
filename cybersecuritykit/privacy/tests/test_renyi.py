"""Renyi differential privacy (Mironov, 2017)."""

import math

import pytest

import cybersecuritykit as csk

privacy = csk.privacy


def renyi_divergence(p, q, alpha, lo=-40.0, hi=40.0, steps=80000):
    # Numerical D_alpha(P || Q) = 1/(alpha - 1) log int p^alpha q^(1 - alpha).
    h = (hi - lo) / steps
    total = 0.0
    for i in range(steps + 1):
        x = lo + i * h
        w = 0.5 if i in (0, steps) else 1.0
        total += w * p(x) ** alpha * q(x) ** (1 - alpha)
    return math.log(total * h) / (alpha - 1)


def normal(mu, sigma):
    return lambda x: math.exp(-((x - mu) ** 2) / (2 * sigma**2)) / (sigma * math.sqrt(2 * math.pi))


def test_gaussian_rdp_matches_numerical_divergence():
    sigma, alpha = 1.5, 3.0
    numeric = renyi_divergence(normal(0.0, sigma), normal(1.0, sigma), alpha, -15.0, 15.0, 30000)
    assert abs(privacy.gaussian_rdp(alpha, sigma) - numeric) < 1e-6
    assert privacy.gaussian_rdp(2.0, 1.0, sensitivity=2.0) == 4.0


def test_laplace_rdp_matches_numerical_divergence():
    b, alpha = 0.8, 2.5
    numeric = renyi_divergence(
        lambda x: privacy.laplace_density(x, 0.0, b),
        lambda x: privacy.laplace_density(x, 1.0, b),
        alpha,
    )
    assert abs(privacy.laplace_rdp(alpha, b) - numeric) < 1e-4
    # As alpha grows the curve rises to the pure epsilon 1/b.
    assert privacy.laplace_rdp(2.0, b) < privacy.laplace_rdp(50.0, b) < 1 / b


def test_rdp_to_dp_conversion():
    assert abs(privacy.rdp_to_dp(0.5, 3.0, 1e-5) - (0.5 + math.log(1e5) / 2)) < 1e-12


def test_rdp_account_composes_by_addition_and_optimises_alpha():
    sigma, steps, delta = 4.0, 100, 1e-5
    alphas = [1.5, 2, 4, 8, 16, 32, 64]
    account = privacy.rdp_account(
        [privacy.gaussian_rdp(a, sigma) for a in alphas], alphas, steps, delta
    )
    assert account.steps == steps and account.delta == delta
    for a, r, e in zip(account.alphas, account.rdp, account.epsilons, strict=False):
        assert abs(r - steps * a / (2 * sigma**2)) < 1e-12
        assert abs(e - (r + math.log(1 / delta) / (a - 1))) < 1e-12
    assert account.epsilon == min(account.epsilons)
    assert account.alpha == alphas[account.epsilons.index(account.epsilon)]


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.gaussian_rdp(1.0, 1.0), ValueError),
        (lambda: privacy.gaussian_rdp(2.0, 0.0), ValueError),
        (lambda: privacy.laplace_rdp(1.0, 1.0), ValueError),
        (lambda: privacy.rdp_to_dp(0.5, 2.0, 0.0), ValueError),
        (lambda: privacy.rdp_to_dp(-0.5, 2.0, 0.1), ValueError),
        (lambda: privacy.rdp_to_dp("0.5", 2.0, 0.1), TypeError),
        (lambda: privacy.rdp_account([], [], 1, 1e-5), ValueError),
        (lambda: privacy.rdp_account([0.1], [2.0, 3.0], 1, 1e-5), ValueError),
        (lambda: privacy.rdp_account([0.1], [2.0], 0, 1e-5), ValueError),
    ],
)
def test_renyi_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
