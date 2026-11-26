r"""Composition theorems for differential privacy (2006, 2010).

Running :math:`k` mechanisms that are :math:`(\varepsilon_i, \delta_i)`-DP on
the same data is :math:`(\sum \varepsilon_i, \sum \delta_i)`-DP (basic
composition, Dwork, Kenthapadi, McSherry, Mironov and Naor, 2006). C. Dwork,
G. N. Rothblum and S. Vadhan, "Boosting and differential privacy", *FOCS*
(2010), 51-60, showed that the privacy loss of :math:`k` independent
:math:`\varepsilon`-DP steps is a sum of bounded random variables, so it
concentrates: for any :math:`\delta' > 0` the composition is
:math:`(\varepsilon', k\delta + \delta')`-DP with
:math:`\varepsilon' = \sqrt{2k\ln(1/\delta')}\,\varepsilon + k\varepsilon(e^\varepsilon - 1)`.
The budget then grows like :math:`\sqrt k` instead of :math:`k`.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import PrivacyBudget, PrivacyLoss

__all__ = ["advanced_composition", "basic_composition", "privacy_loss_samples"]


def _epsilon(value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("epsilon must be a real number")
    if not 0 <= value < math.inf:
        raise ValueError("epsilon must be finite and non-negative")


def basic_composition(
    epsilons: Sequence[float], deltas: Sequence[float] | None = None
) -> PrivacyBudget:
    """Add the budgets of a sequence of mechanisms.

    Parameters
    ----------
    epsilons : sequence of float
        Non-negative budgets, at least one.
    deltas : sequence of float, optional
        Matching failure probabilities; all zero by default.

    Returns
    -------
    PrivacyBudget

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.basic_composition([0.5, 0.5])
    PrivacyBudget(epsilon=1.0, delta=0.0)
    """
    eps = tuple(epsilons)
    ds = tuple(deltas) if deltas is not None else (0.0,) * len(eps)
    if not eps or len(ds) != len(eps):
        raise ValueError("need one delta per epsilon and at least one mechanism")
    for e in eps:
        _epsilon(e)
    for d in ds:
        _validation.probability(d, "delta")
    return PrivacyBudget(float(sum(eps)), float(sum(ds)))


def advanced_composition(epsilon: float, delta: float, k: int, delta_prime: float) -> PrivacyBudget:
    r"""The Dwork-Rothblum-Vadhan bound for ``k`` uses of an :math:`(\varepsilon, \delta)` step.

    Parameters
    ----------
    epsilon : float
        Per-step budget.
    delta : float
        Per-step failure probability.
    k : int
        Number of steps, at least 1.
    delta_prime : float
        Slack :math:`\delta'` in :math:`(0, 1)`.

    Returns
    -------
    PrivacyBudget
        :math:`\varepsilon' = \sqrt{2k\ln(1/\delta')}\varepsilon + k\varepsilon(e^\varepsilon-1)`
        and :math:`\delta'' = k\delta + \delta'`.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.advanced_composition(0.01, 0.0, 1000, 1e-6).epsilon, 3)
    1.763
    """
    _epsilon(epsilon)
    _validation.probability(delta, "delta")
    _validation.integer(k, "k", minimum=1)
    _validation.probability(delta_prime, "delta_prime")
    if delta_prime in (0, 1):
        raise ValueError("delta_prime must be strictly between 0 and 1")
    eps = math.sqrt(2 * k * math.log(1 / delta_prime)) * epsilon + k * epsilon * math.expm1(epsilon)
    return PrivacyBudget(eps, k * delta + delta_prime)


def privacy_loss_samples(
    epsilon: float, k: int, seed: int = DEFAULT_SEED, *, samples: int = 1000
) -> PrivacyLoss:
    r"""Sample the total privacy loss of ``k`` Laplace releases of a count.

    The datasets differ in one person, so the true counts are 0 and 1. Each
    release :math:`x \sim \mathrm{Lap}(0, 1/\varepsilon)` is drawn from the
    first, and its loss is
    :math:`\ln \frac{p(x \mid 0)}{p(x \mid 1)} = \varepsilon(|x - 1| - |x|)`,
    which lies in :math:`[-\varepsilon, \varepsilon]` and has mean
    :math:`\varepsilon + e^{-\varepsilon} - 1`.

    Parameters
    ----------
    epsilon : float
        Per-release budget, positive.
    k : int
        Releases per transcript, at least 1.
    seed : int, optional
    samples : int, optional
        Number of transcripts, at least 1.

    Returns
    -------
    PrivacyLoss

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> loss = privacy.privacy_loss_samples(0.5, 10, seed=1, samples=100)
    >>> max(loss.losses) <= 5.0
    True
    """
    _validation.positive(epsilon, "epsilon")
    _validation.integer(k, "k", minimum=1)
    _validation.seed(seed)
    _validation.integer(samples, "samples", minimum=1)
    rng = random.Random(seed)
    b = 1 / epsilon
    losses = []
    for _ in range(samples):
        total = 0.0
        for _ in range(k):
            x = b * (rng.expovariate(1.0) - rng.expovariate(1.0))
            total += epsilon * (abs(x - 1) - abs(x))
        losses.append(total)
    return PrivacyLoss(epsilon, k, tuple(losses), sum(losses) / samples)
