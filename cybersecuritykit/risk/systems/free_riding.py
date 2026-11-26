"""System reliability and free riding (Varian, 2004).

H. R. Varian, "System reliability and free riding", in L. J. Camp and S. Lewis
(eds.), *Economics of Information Security*, Kluwer, 2004, pp. 1-15; building
on R. Anderson, "Why information security is hard: an economic perspective"
(ACSAC 2001). Each player ``i`` values the system's security at ``v_i`` and
pays ``c_i`` per unit of effort. Security depends on the efforts through one
of Hirshleifer's three technologies: their sum (total effort), their minimum
(weakest link) or their maximum (best shot). With ``P(X) = 1 - e^(-X)`` the
equilibria have closed forms, and every player but one free rides under total
effort and best shot. Varian's paper allows a general ``P``; this exponential
choice is the teaching version.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import FreeRidingResult

__all__ = ["TECHNOLOGIES", "free_riding"]

TECHNOLOGIES = ("total effort", "weakest link", "best shot")
"""tuple of str: How individual efforts combine into system security."""


def _level(technology: str, efforts: Sequence[float]) -> float:
    if technology == "total effort":
        return sum(efforts)
    if technology == "weakest link":
        return min(efforts)
    return max(efforts)


def free_riding(
    values: Sequence[float], costs: Sequence[float], technology: str
) -> FreeRidingResult:
    """Compare the Nash and the socially optimal security efforts.

    Parameters
    ----------
    values, costs : sequence of float
        Each player's positive value of security and cost per unit of effort.
    technology : {"total effort", "weakest link", "best shot"}
        How efforts combine.

    Returns
    -------
    FreeRidingResult
        Efforts, security levels and total welfare in both cases. Under
        weakest link the largest Nash equilibrium is reported; under best shot
        the one where the player with the highest ``v/c`` provides.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.free_riding([4, 2, 1], [1, 1, 1], "total effort").nash_efforts[1:]
    (0.0, 0.0)
    """
    if technology not in TECHNOLOGIES:
        raise ValueError(f"technology must be one of {TECHNOLOGIES}")
    if len(values) != len(costs) or not values:
        raise ValueError("values and costs must be non-empty and of equal length")
    for v, c in zip(values, costs, strict=True):
        _validation.positive(v, "value")
        _validation.positive(c, "cost")
    n = len(values)
    own = [max(0.0, math.log(v / c)) for v, c in zip(values, costs, strict=True)]
    keen = max(range(n), key=lambda i: own[i])
    cheap = min(range(n), key=lambda i: costs[i])
    total_value = sum(values)
    nash = [0.0] * n
    optimal = [0.0] * n
    if technology == "weakest link":
        nash = [min(own)] * n
        optimal = [max(0.0, math.log(total_value / sum(costs)))] * n
    else:
        nash[keen] = own[keen]
        optimal[cheap] = max(0.0, math.log(total_value / costs[cheap]))

    def welfare(efforts: Sequence[float]) -> float:
        security = 1 - math.exp(-_level(technology, efforts))
        return total_value * security - sum(c * x for c, x in zip(costs, efforts, strict=True))

    return FreeRidingResult(
        technology,
        tuple(nash),
        _level(technology, nash),
        welfare(nash),
        tuple(optimal),
        _level(technology, optimal),
        welfare(optimal),
    )
