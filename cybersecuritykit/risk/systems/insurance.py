"""Cyber-insurance and correlated risk (Böhme, 2005).

R. Böhme, "Cyber-insurance revisited", *Workshop on the Economics of
Information Security* (WEIS), 2005; extended in R. Böhme and G. Schwartz,
"Modeling cyber-insurance" (WEIS 2010). When firms run the same software one
exploit hits many of them at once, so the insurer's claims are correlated. The
number of claims among ``n`` firms is then beta-binomial rather than binomial;
its fat right tail forces the insurer to hold more capital and charge a higher
premium, and once that premium exceeds what risk-averse firms will pay, the
market disappears. Here the premium is set so that premiums cover the claims in
all but a fraction ``epsilon`` of years, and firms have CARA utility.
"""

from __future__ import annotations

import itertools
import math

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import InsuranceResult

__all__ = ["claims_distribution", "cyber_insurance"]


def claims_distribution(n: int, p: float, correlation: float) -> tuple[float, ...]:
    """Return the distribution of the number of claims among ``n`` firms.

    Each firm is hit with probability ``p``; ``correlation`` is the pairwise
    correlation of the hits (the beta-binomial's intra-class correlation).

    Parameters
    ----------
    n : int
        Number of insured firms (at least 1).
    p : float
        Probability of a loss, in (0, 1).
    correlation : float
        In [0, 1); 0 gives the binomial distribution.

    Returns
    -------
    tuple of float
        Probabilities of 0, 1, ..., n claims.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.claims_distribution(1, 0.3, 0.5)
    (0.7, 0.3)
    """
    _validation.integer(n, "n", 1)
    _validation.probability(p, "p")
    _validation.probability(correlation, "correlation")
    if p in (0, 1) or correlation == 1:
        raise ValueError("p must be in (0, 1) and correlation in [0, 1)")
    # Beta-binomial a + b = (1 - rho) / rho; a zero or subnormal rho makes it infinite,
    # which is the binomial limit.
    scale = (1 - correlation) / correlation if correlation else math.inf
    if math.isinf(scale):
        log = [
            math.lgamma(n + 1)
            - math.lgamma(k + 1)
            - math.lgamma(n - k + 1)
            + k * math.log(p)
            + (n - k) * math.log(1 - p)
            for k in range(n + 1)
        ]
    else:
        a = p * scale
        b = (1 - p) * scale
        # B(k + a, n - k + b) / B(a, b) as rising factorials: lgamma differences of the
        # huge a and b of a weak correlation would cancel catastrophically.
        up_a = [0.0, *itertools.accumulate(math.log(a + i) for i in range(n))]
        up_b = [0.0, *itertools.accumulate(math.log(b + i) for i in range(n))]
        up_ab = math.fsum(math.log(a + b + i) for i in range(n))
        log = [
            math.lgamma(n + 1)
            - math.lgamma(k + 1)
            - math.lgamma(n - k + 1)
            + up_a[k]
            + up_b[n - k]
            - up_ab
            for k in range(n + 1)
        ]
    return tuple(round(math.exp(x), 15) for x in log)


def cyber_insurance(
    n: int,
    p: float,
    correlation: float,
    loss: float,
    risk_aversion: float,
    epsilon: float = 0.01,
) -> InsuranceResult:
    """Decide whether insurers can offer cover that risk-averse firms will buy.

    Parameters
    ----------
    n : int
        Number of insured firms.
    p : float
        Probability that a firm suffers the loss in a year, in (0, 1).
    correlation : float
        Pairwise correlation of losses, in [0, 1).
    loss : float
        Positive loss per firm.
    risk_aversion : float
        Positive CARA coefficient ``a`` of the firms' utility ``-exp(-a w)``.
    epsilon : float, optional
        Probability, in (0, 1), that the claims exceed the premiums collected.

    Returns
    -------
    InsuranceResult
        Claims distribution, premium, willingness to pay and market existence.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.cyber_insurance(100, 0.05, 0.0, 1.0, 2.0).market_exists
    True
    """
    claims = claims_distribution(n, p, correlation)
    _validation.positive(loss, "loss")
    _validation.positive(risk_aversion, "risk_aversion")
    _validation.positive(epsilon, "epsilon")
    if epsilon >= 1:
        raise ValueError("epsilon must be in (0, 1)")
    # Rounding can leave the total a hair below 1; then every claim is the quantile.
    totals = enumerate(itertools.accumulate(claims))
    quantile = next((k for k, total in totals if total >= 1 - epsilon - 1e-12), n)
    premium = loss * quantile / n
    a = risk_aversion
    willingness = math.log(1 - p + p * math.exp(a * loss)) / a
    return InsuranceResult(claims, premium, willingness, premium <= willingness)
