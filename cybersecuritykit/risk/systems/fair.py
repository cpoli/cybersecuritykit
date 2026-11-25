"""Factor Analysis of Information Risk (Jones, 2006).

J. A. Jones, *An Introduction to Factor Analysis of Information Risk (FAIR)*,
Risk Management Insight, 2006; standardized as The Open Group's O-RA and
O-RT. FAIR breaks risk into the loss event frequency (threat event frequency
times vulnerability, the chance that a threat event becomes a loss) and the
loss magnitude, each estimated as a range, and combines them by Monte Carlo
into a distribution of annual loss. Here every estimate is a PERT distribution
given as (minimum, most likely, maximum), loss events per year are Poisson, and
the sub-factors below vulnerability (threat capability, resistance strength)
and the primary/secondary loss split are left out.
"""

from __future__ import annotations

import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.risk.core.base import FAIRResult
from cybersecuritykit.risk.utils.sampling import non_negative, pert, poisson

__all__ = ["fair_simulation"]

PERCENTILES = (50, 90, 99)
"""tuple of int: Percentiles of the annual loss reported by :func:`fair_simulation`."""


def _range(estimate: tuple[float, float, float], name: str) -> tuple[float, float, float]:
    if len(estimate) != 3:
        raise ValueError(f"{name} must be (minimum, most likely, maximum)")
    low, mode, high = (non_negative(x, name) for x in estimate)
    if not low <= mode <= high:
        raise ValueError(f"{name} must satisfy minimum <= most likely <= maximum")
    return low, mode, high


def fair_simulation(
    threat_event_frequency: tuple[float, float, float],
    vulnerability: tuple[float, float, float],
    loss_magnitude: tuple[float, float, float],
    years: int = 10_000,
    seed: int = DEFAULT_SEED,
) -> FAIRResult:
    """Simulate the annual loss of a FAIR scenario.

    Parameters
    ----------
    threat_event_frequency : tuple of float
        PERT range of threat events per year.
    vulnerability : tuple of float
        PERT range, within [0, 1], of the probability that an event causes a loss.
    loss_magnitude : tuple of float
        PERT range of the loss per loss event.
    years : int, optional
        Number of simulated years (at least 1).
    seed : int, optional
        Seed of the simulation.

    Returns
    -------
    FAIRResult
        Annual losses, their mean and percentiles; ``exceedance`` gives the
        loss exceedance curve.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> result = risk.fair_simulation((1, 2, 4), (0.1, 0.3, 0.5), (10, 50, 200), years=100)
    >>> result.percentiles[50] <= result.percentiles[99]
    True
    """
    tef = _range(threat_event_frequency, "threat_event_frequency")
    vuln = _range(vulnerability, "vulnerability")
    for x in vuln:
        _validation.probability(x, "vulnerability")
    magnitude = _range(loss_magnitude, "loss_magnitude")
    _validation.integer(years, "years", 1)
    _validation.seed(seed)
    rng = random.Random(seed)
    losses = []
    for _ in range(years):
        frequency = pert(rng, *tef) * pert(rng, *vuln)
        events = poisson(rng, frequency)
        losses.append(math.fsum(pert(rng, *magnitude) for _ in range(events)))
    ordered = sorted(losses)
    percentiles = {
        q: ordered[min(years - 1, math.ceil(q / 100 * years) - 1)] for q in PERCENTILES
    }
    return FAIRResult(tuple(losses), math.fsum(losses) / years, percentiles)
