"""DP-SGD and the moments accountant (Abadi et al., 2016)."""

import math

import pytest

import cybersecuritykit as csk

privacy = csk.privacy


def mixture_moment(q, sigma, alpha, steps=40000):
    # A_alpha = E_{z ~ N(0, sigma^2)} [((1 - q) + q exp((2z - 1) / (2 sigma^2)))^alpha].
    lo, hi = -12 * sigma, 12 * sigma
    h = (hi - lo) / steps
    total = 0.0
    for i in range(steps + 1):
        z = lo + i * h
        density = math.exp(-(z**2) / (2 * sigma**2)) / (sigma * math.sqrt(2 * math.pi))
        ratio = (1 - q) + q * math.exp((2 * z - 1) / (2 * sigma**2))
        total += (0.5 if i in (0, steps) else 1.0) * density * ratio**alpha
    return total * h


def test_sampled_gaussian_rdp_matches_the_mixture_integral():
    q, sigma, alpha = 0.1, 1.2, 4
    numeric = math.log(mixture_moment(q, sigma, alpha)) / (alpha - 1)
    assert abs(privacy.sampled_gaussian_rdp(q, sigma, alpha) - numeric) < 1e-8


def test_sampled_gaussian_rdp_limits():
    # Sampling everyone is the plain Gaussian mechanism; sampling no one leaks nothing.
    assert abs(privacy.sampled_gaussian_rdp(1.0, 2.0, 5) - privacy.gaussian_rdp(5, 2.0)) < 1e-12
    assert privacy.sampled_gaussian_rdp(0.0, 2.0, 5) == 0.0
    # Subsampling amplifies privacy.
    assert privacy.sampled_gaussian_rdp(0.01, 2.0, 5) < privacy.gaussian_rdp(5, 2.0) / 100


def test_moments_accountant_is_an_rdp_account():
    account = privacy.moments_accountant(0.01, 1.1, 1000, 1e-5)
    alphas = tuple(range(2, 65))
    assert account.alphas == alphas and account.steps == 1000
    curve = [privacy.sampled_gaussian_rdp(0.01, 1.1, a) for a in alphas]
    assert account == privacy.rdp_account(curve, alphas, 1000, 1e-5)
    longer = privacy.moments_accountant(0.01, 1.1, 4000, 1e-5)
    assert account.epsilon < longer.epsilon < 4 * account.epsilon


def test_synthetic_classification_is_seeded_and_balanced():
    data = privacy.synthetic_classification(200, seed=3)
    assert len(data.features) == len(data.labels) == 200
    assert set(data.labels) == {0, 1} and sum(data.labels) == 100
    assert data == privacy.synthetic_classification(200, seed=3)


def test_non_private_sgd_learns_the_classes():
    data = privacy.synthetic_classification(300, seed=1)
    result = privacy.dp_sgd(data, steps=300, sample_rate=0.1, clip=10.0, sigma=0.0, seed=2)
    assert result.accuracy > 0.9
    assert result.epsilon == math.inf
    assert len(result.weights) == 2 and len(result.losses) == 300


def test_private_sgd_reports_its_accountant_epsilon_and_still_learns():
    data = privacy.synthetic_classification(300, seed=1)
    result = privacy.dp_sgd(data, steps=300, sample_rate=0.1, clip=1.0, sigma=1.0, seed=2)
    expected = privacy.moments_accountant(0.1, 1.0, 300, 1e-5).epsilon
    assert abs(result.epsilon - expected) < 1e-12
    assert result.accuracy > 0.8
    noisier = privacy.dp_sgd(data, steps=300, sample_rate=0.1, clip=1.0, sigma=4.0, seed=2)
    assert noisier.epsilon < result.epsilon


def test_clipping_bounds_each_update():
    # With no noise, one step moves the parameters by at most lr * clip * lot / (q N).
    data = privacy.synthetic_classification(100, seed=4)
    result = privacy.dp_sgd(
        data, steps=1, sample_rate=0.2, clip=0.01, sigma=0.0, learning_rate=1.0, seed=5
    )
    norm = math.sqrt(sum(w * w for w in result.weights) + result.bias**2)
    assert norm <= 0.01 * 100 / 20 + 1e-12


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.sampled_gaussian_rdp(1.5, 1.0, 2), ValueError),
        (lambda: privacy.sampled_gaussian_rdp(0.5, 1.0, 1), ValueError),
        (lambda: privacy.sampled_gaussian_rdp(0.5, 1.0, 2.5), TypeError),
        (lambda: privacy.sampled_gaussian_rdp(0.5, 0.0, 2), ValueError),
        (lambda: privacy.synthetic_classification(1), ValueError),
        (lambda: privacy.dp_sgd(privacy.synthetic_classification(10), sigma=-1.0), ValueError),
        (lambda: privacy.dp_sgd(privacy.synthetic_classification(10), steps=0), ValueError),
        (lambda: privacy.dp_sgd(privacy.synthetic_classification(10), sigma=True), TypeError),
        (lambda: privacy.dp_sgd(privacy.synthetic_classification(10), sample_rate=0.0), ValueError),
        (lambda: privacy.dp_sgd(privacy.synthetic_classification(10), clip=0.0), ValueError),
    ],
)
def test_dpsgd_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
