"""Seeded samplers and argument checks shared by the risk models."""

from __future__ import annotations

import math
import random

__all__ = ["non_negative", "pert", "poisson"]


def non_negative(value: float, name: str) -> float:
    """Return ``value`` as a float after checking it is a finite real number >= 0.

    Raises
    ------
    TypeError
        ``value`` is not a real number (booleans are rejected).
    ValueError
        ``value`` is negative, infinite or NaN.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a real number")
    if not 0 <= value < math.inf:
        raise ValueError(f"{name} must be non-negative and finite")
    return float(value)


def poisson(rng: random.Random, lam: float) -> int:
    """Draw a Poisson count with mean ``lam`` (Knuth's multiplication method, split for large means).

    Examples
    --------
    >>> import random
    >>> from cybersecuritykit.risk.utils.sampling import poisson
    >>> poisson(random.Random(1), 0.0)
    0
    """
    count = 0
    while lam > 0:
        step = min(lam, 500.0)
        lam -= step
        limit, product = math.exp(-step), rng.random()
        while product > limit:
            count += 1
            product *= rng.random()
    return count


def pert(rng: random.Random, low: float, mode: float, high: float) -> float:
    """Draw from the PERT distribution: a beta on [low, high] with shape 4 around ``mode``.

    Examples
    --------
    >>> import random
    >>> from cybersecuritykit.risk.utils.sampling import pert
    >>> 1 <= pert(random.Random(1), 1, 2, 5) <= 5
    True
    """
    if high == low:
        return float(low)
    a = 1 + 4 * (mode - low) / (high - low)
    b = 1 + 4 * (high - mode) / (high - low)
    return low + (high - low) * rng.betavariate(a, b)
