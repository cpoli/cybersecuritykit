r"""The Laplace mechanism (2006) and the exponential mechanism (2007).

C. Dwork, F. McSherry, K. Nissim and A. Smith, "Calibrating noise to
sensitivity in private data analysis", *Theory of Cryptography Conference*
(2006), LNCS 3876, 265-284. A randomized algorithm :math:`M` is
:math:`\varepsilon`-differentially private if, for all datasets :math:`D, D'`
differing in one person and every set of outputs :math:`S`,
:math:`\Pr[M(D) \in S] \le e^{\varepsilon} \Pr[M(D') \in S]`. A numeric query
with sensitivity :math:`\Delta f = \max |f(D) - f(D')|` becomes private by
adding Laplace noise of scale :math:`\Delta f / \varepsilon`.

F. McSherry and K. Talwar, "Mechanism design via differential privacy",
*FOCS* (2007), 94-103. When the output is a choice rather than a number,
pick candidate :math:`r` with probability proportional to
:math:`\exp(\varepsilon u(D, r) / 2\Delta u)`.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import ExponentialChoice, LaplaceRelease

__all__ = ["exponential_mechanism", "laplace_density", "laplace_mechanism"]


def _real(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a real number")
    return float(value)


def laplace_density(x: float, mu: float, scale: float) -> float:
    r"""Density :math:`\frac{1}{2b} e^{-|x - \mu| / b}` of the Laplace distribution.

    Parameters
    ----------
    x, mu : float
        Point and location.
    scale : float
        Scale :math:`b > 0`.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.laplace_density(0.0, 0.0, 2.0)
    0.25
    """
    _validation.positive(scale, "scale")
    return math.exp(-abs(_real(x, "x") - _real(mu, "mu")) / scale) / (2 * scale)


def laplace_mechanism(
    value: float,
    sensitivity: float,
    epsilon: float,
    seed: int = DEFAULT_SEED,
    *,
    samples: int = 1,
) -> LaplaceRelease:
    r"""Release ``value`` with Laplace noise of scale ``sensitivity / epsilon``.

    The noise is drawn as the difference of two exponential variables, which
    is Laplace distributed.

    Parameters
    ----------
    value : float
        True answer of the query.
    sensitivity : float
        Its global sensitivity :math:`\Delta f > 0`.
    epsilon : float
        Privacy budget :math:`\varepsilon > 0` of each release.
    seed : int, optional
    samples : int, optional
        Number of independent releases, at least 1. Each one spends
        ``epsilon``.

    Returns
    -------
    LaplaceRelease

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> release = privacy.laplace_mechanism(42.0, 1.0, 0.5, seed=1)
    >>> release.scale, len(release.releases)
    (2.0, 1)
    """
    v = _real(value, "value")
    _validation.positive(sensitivity, "sensitivity")
    _validation.positive(epsilon, "epsilon")
    _validation.seed(seed)
    _validation.integer(samples, "samples", minimum=1)
    rng = random.Random(seed)
    b = sensitivity / epsilon
    noisy = tuple(v + b * (rng.expovariate(1.0) - rng.expovariate(1.0)) for _ in range(samples))
    return LaplaceRelease(v, sensitivity, epsilon, b, noisy)


def exponential_mechanism(
    candidates: Sequence[str],
    scores: Sequence[float],
    sensitivity: float,
    epsilon: float,
    seed: int = DEFAULT_SEED,
    *,
    samples: int = 1,
) -> ExponentialChoice:
    r"""Choose among ``candidates`` with probability :math:`\propto e^{\varepsilon u / 2\Delta u}`.

    Parameters
    ----------
    candidates : sequence of str
        The possible outputs, at least one.
    scores : sequence of float
        Utility :math:`u(D, r)` of each candidate on the private data.
    sensitivity : float
        Largest change :math:`\Delta u > 0` of any score between
        neighbouring datasets.
    epsilon : float
        Budget :math:`\varepsilon > 0` of each selection.
    seed : int, optional
    samples : int, optional
        Number of independent selections, at least 1.

    Returns
    -------
    ExponentialChoice

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> choice = privacy.exponential_mechanism(["a", "b"], [0.0, 1.0], 1.0, 2.0)
    >>> [round(p, 3) for p in choice.probabilities]
    [0.269, 0.731]
    """
    names = tuple(candidates)
    us = tuple(_real(u, "score") for u in scores)
    if not names or len(names) != len(us):
        raise ValueError("need one score per candidate and at least one candidate")
    _validation.positive(sensitivity, "sensitivity")
    _validation.positive(epsilon, "epsilon")
    _validation.seed(seed)
    _validation.integer(samples, "samples", minimum=1)
    top = max(us)
    weights = [math.exp(epsilon * (u - top) / (2 * sensitivity)) for u in us]
    total = sum(weights)
    probabilities = tuple(w / total for w in weights)
    rng = random.Random(seed)
    choices = tuple(rng.choices(names, weights=probabilities, k=samples))
    return ExponentialChoice(names, us, probabilities, choices)
