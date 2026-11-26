"""Heavy-tailed data-breach sizes (Edwards, Hofmeyr and Forrest, 2016).

B. Edwards, S. Hofmeyr and S. Forrest, "Hype and heavy tails: a closer look at
data breaches", *Journal of Cybersecurity* 2(1), 3-14, 2016. Fitting ten years
of reported breaches, they found that breach sizes follow a lognormal rather
than a power law, and that neither their size nor their frequency had grown
once the heavy tail is accounted for: the "breaches are getting worse"
headlines were what heavy-tailed data looks like. This module fits both
distributions by maximum likelihood and compares them with the
log-likelihood-ratio test of Clauset, Shalizi and Newman (2009) and Vuong
(1989). The data are synthetic, not the Privacy Rights Clearinghouse records.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.risk.core.base import BreachFit

__all__ = ["BREACH_DISTRIBUTIONS", "breach_size_fit", "synthetic_breach_sizes"]

BREACH_DISTRIBUTIONS = ("lognormal", "power law")
"""tuple of str: Candidate distributions of breach sizes."""


def synthetic_breach_sizes(
    n: int,
    distribution: str = "lognormal",
    *,
    mu: float = 10.0,
    sigma: float = 2.0,
    alpha: float = 2.0,
    xmin: float = 1_000.0,
    seed: int = DEFAULT_SEED,
) -> tuple[float, ...]:
    """Draw synthetic breach sizes (records lost).

    Parameters
    ----------
    n : int
        Number of breaches (at least 1).
    distribution : {"lognormal", "power law"}
        The generating distribution.
    mu, sigma : float, optional
        Lognormal parameters of ``ln(size)``.
    alpha, xmin : float, optional
        Power-law exponent (above 1) and lower cut-off.
    seed : int, optional
        Seed of the draw.

    Returns
    -------
    tuple of float

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> len(risk.synthetic_breach_sizes(5, seed=1))
    5
    """
    if distribution not in BREACH_DISTRIBUTIONS:
        raise ValueError(f"distribution must be one of {BREACH_DISTRIBUTIONS}")
    _validation.integer(n, "n", 1)
    _validation.positive(sigma, "sigma")
    _validation.positive(xmin, "xmin")
    _validation.positive(alpha - 1, "alpha - 1")
    _validation.seed(seed)
    rng = random.Random(seed)
    if distribution == "lognormal":
        return tuple(rng.lognormvariate(mu, sigma) for _ in range(n))
    return tuple(xmin * (1 - rng.random()) ** (-1 / (alpha - 1)) for _ in range(n))


def _log_normal_density(x: float, mu: float, sigma: float, xmin: float) -> float:
    z = (math.log(x) - mu) / sigma
    tail = 0.5 * math.erfc((math.log(xmin) - mu) / (sigma * math.sqrt(2)))
    return -math.log(x * sigma * math.sqrt(2 * math.pi)) - z * z / 2 - math.log(tail)


def breach_size_fit(sizes: Sequence[float], xmin: float | None = None) -> BreachFit:
    """Fit lognormal and power-law distributions to breach sizes and compare them.

    Parameters
    ----------
    sizes : sequence of float
        Positive breach sizes.
    xmin : float, optional
        Lower cut-off for both fits; the smallest size by default. At least two
        sizes must lie at or above it, and not all equal.

    Returns
    -------
    BreachFit
        Both fits, the log-likelihood ratio, its p-value and the preferred model.

    Examples
    --------
    >>> import math
    >>> from cybersecuritykit import risk
    >>> risk.breach_size_fit([1.0, math.e]).power_law_alpha
    3.0
    """
    for x in sizes:
        _validation.positive(x, "breach size")
    cut = min(sizes) if xmin is None and sizes else xmin
    if cut is None:
        raise ValueError("at least two distinct sizes are needed")
    _validation.positive(cut, "xmin")
    tail = [float(x) for x in sizes if x >= cut]
    logs = [math.log(x) for x in tail]
    n = len(tail)
    if n < 2 or max(tail) == min(tail):
        raise ValueError("at least two distinct sizes at or above xmin are needed")
    mu = math.fsum(logs) / n
    sigma = math.sqrt(math.fsum((y - mu) ** 2 for y in logs) / n)
    excess = math.fsum(y - math.log(cut) for y in logs)
    alpha = 1 + n / excess
    differences = [
        _log_normal_density(x, mu, sigma, cut)
        - (math.log((alpha - 1) / cut) - alpha * math.log(x / cut))
        for x in tail
    ]
    ratio = math.fsum(differences)
    mean = ratio / n
    spread = math.sqrt(math.fsum((d - mean) ** 2 for d in differences) / n)
    p_value = math.erfc(abs(ratio) / (math.sqrt(2 * n) * spread)) if spread > 0 else 1.0
    preferred = "lognormal" if ratio > 0 else "power law"
    return BreachFit(float(cut), mu, sigma, alpha, ratio, p_value, preferred)
