r"""Differentially private SGD and the moments accountant (2016).

M. Abadi, A. Chu, I. Goodfellow, H. B. McMahan, I. Mironov, K. Talwar and
L. Zhang, "Deep learning with differential privacy", *ACM CCS* (2016),
308-318. Each step samples a lot (every example independently with
probability :math:`q`), clips every per-example gradient to norm :math:`C`,
adds Gaussian noise :math:`\mathcal N(0, \sigma^2 C^2 I)` to their sum and
takes a gradient step. The *moments accountant* tracks the log moments of
the privacy loss of the subsampled Gaussian mechanism; in today's language
that is its Renyi DP curve, which for integer orders is

.. math::

    \varepsilon(\alpha) = \frac{1}{\alpha - 1} \ln \sum_{k=0}^{\alpha}
    \binom{\alpha}{k} (1 - q)^{\alpha - k} q^k e^{(k^2 - k)/(2\sigma^2)}.

The teaching version trains a two-feature logistic regression on synthetic
data instead of a deep network.
"""

import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import ClassificationData, DPSGDResult, RDPAccount
from cybersecuritykit.privacy.systems.renyi import rdp_account

__all__ = [
    "dp_sgd",
    "moments_accountant",
    "sampled_gaussian_rdp",
    "synthetic_classification",
]

_ORDERS = tuple(range(2, 65))


def sampled_gaussian_rdp(q: float, sigma: float, alpha: int) -> float:
    """Renyi DP of one step of the Poisson-subsampled Gaussian mechanism.

    Parameters
    ----------
    q : float
        Sampling rate in :math:`[0, 1]`.
    sigma : float
        Noise multiplier, positive.
    alpha : int
        Integer order, at least 2.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.sampled_gaussian_rdp(1.0, 1.0, 2)
    1.0
    """
    _validation.probability(q, "q")
    _validation.positive(sigma, "sigma")
    _validation.integer(alpha, "alpha", minimum=2)
    if q == 0:
        return 0.0
    if q == 1:
        return alpha / (2 * sigma**2)
    logs = [
        math.log(math.comb(alpha, k))
        + (alpha - k) * math.log(1 - q)
        + k * math.log(q)
        + (k * k - k) / (2 * sigma**2)
        for k in range(alpha + 1)
    ]
    top = max(logs)
    return (top + math.log(sum(math.exp(v - top) for v in logs))) / (alpha - 1)


def moments_accountant(q: float, sigma: float, steps: int, delta: float) -> RDPAccount:
    """Budget of ``steps`` subsampled Gaussian steps over orders 2 to 64.

    Parameters
    ----------
    q : float
        Sampling rate.
    sigma : float
        Noise multiplier.
    steps : int
        Training steps, at least 1.
    delta : float
        Target :math:`\\delta` in :math:`(0, 1)`.

    Returns
    -------
    RDPAccount

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.moments_accountant(0.01, 1.1, 1000, 1e-5).epsilon, 2)
    2.09
    """
    curve = [sampled_gaussian_rdp(q, sigma, a) for a in _ORDERS]
    return rdp_account(curve, _ORDERS, steps, delta)


def synthetic_classification(size: int, seed: int = DEFAULT_SEED) -> ClassificationData:
    """Two Gaussian blobs, at :math:`(-1.5, -1.5)` (class 0) and :math:`(1.5, 1.5)` (class 1).

    Parameters
    ----------
    size : int
        Number of examples, at least 2; labels alternate 0, 1, 0, ...
    seed : int, optional

    Returns
    -------
    ClassificationData

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.synthetic_classification(4, seed=1).labels
    (0, 1, 0, 1)
    """
    _validation.integer(size, "size", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    labels = tuple(i % 2 for i in range(size))
    features = tuple((rng.gauss(3.0 * y - 1.5, 1.0), rng.gauss(3.0 * y - 1.5, 1.0)) for y in labels)
    return ClassificationData(features, labels)


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1 / (1 + math.exp(-z))
    e = math.exp(z)
    return e / (1 + e)


def dp_sgd(
    data: ClassificationData,
    *,
    steps: int = 200,
    sample_rate: float = 0.1,
    clip: float = 1.0,
    sigma: float = 1.0,
    learning_rate: float = 0.5,
    delta: float = 1e-5,
    seed: int = DEFAULT_SEED,
) -> DPSGDResult:
    """Train a logistic regression with clipped, noised, subsampled gradients.

    Parameters
    ----------
    data : ClassificationData
    steps : int, optional
        Number of lots, at least 1.
    sample_rate : float, optional
        Poisson sampling rate :math:`q` in :math:`(0, 1]`.
    clip : float, optional
        Per-example gradient norm bound :math:`C`, positive.
    sigma : float, optional
        Noise multiplier, non-negative; 0 trains without privacy.
    learning_rate : float, optional
        Positive step size.
    delta : float, optional
        Target :math:`\\delta` for the reported epsilon.
    seed : int, optional

    Returns
    -------
    DPSGDResult

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.synthetic_classification(100, seed=1)
    >>> result = privacy.dp_sgd(data, steps=50, seed=2)
    >>> result.accuracy > 0.8, round(result.epsilon, 2)
    (True, 6.77)
    """
    _validation.integer(steps, "steps", minimum=1)
    _validation.probability(sample_rate, "sample_rate")
    if sample_rate == 0:
        raise ValueError("sample_rate must be positive")
    _validation.positive(clip, "clip")
    if isinstance(sigma, bool) or not isinstance(sigma, (int, float)):
        raise TypeError("sigma must be a real number")
    if not 0 <= sigma < math.inf:
        raise ValueError("sigma must be finite and non-negative")
    _validation.positive(learning_rate, "learning_rate")
    _validation.seed(seed)
    rng = random.Random(seed)
    xs, ys = data.features, data.labels
    n = len(ys)
    w = [0.0, 0.0]
    b = 0.0
    losses = []
    for _ in range(steps):
        total = [0.0, 0.0, 0.0]
        for (x1, x2), y in zip(xs, ys, strict=False):
            if rng.random() >= sample_rate:
                continue
            r = _sigmoid(w[0] * x1 + w[1] * x2 + b) - y
            g = (r * x1, r * x2, r)
            scale = min(1.0, clip / max(math.sqrt(sum(v * v for v in g)), 1e-300))
            for i in range(3):
                total[i] += g[i] * scale
        if sigma > 0:
            for i in range(3):
                total[i] += rng.gauss(0.0, sigma * clip)
        step = learning_rate / (sample_rate * n)
        w = [w[0] - step * total[0], w[1] - step * total[1]]
        b -= step * total[2]
        losses.append(_log_loss(w, b, data))
    correct = sum(
        (w[0] * x1 + w[1] * x2 + b > 0) == (y == 1) for (x1, x2), y in zip(xs, ys, strict=False)
    )
    if sigma > 0:
        epsilon = moments_accountant(sample_rate, sigma, steps, delta).epsilon
    else:
        epsilon = math.inf
    return DPSGDResult(tuple(w), b, correct / n, tuple(losses), epsilon, delta)


def _log_loss(w: list[float], b: float, data: ClassificationData) -> float:
    total = 0.0
    for (x1, x2), y in zip(data.features, data.labels, strict=False):
        p = min(max(_sigmoid(w[0] * x1 + w[1] * x2 + b), 1e-12), 1 - 1e-12)
        total -= y * math.log(p) + (1 - y) * math.log(1 - p)
    return total / len(data.labels)
