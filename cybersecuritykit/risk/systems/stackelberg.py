"""Stackelberg security games (ARMOR at Los Angeles airport, 2008).

J. Pita, M. Jain, J. Marecki, F. Ordóñez, C. Portway, M. Tambe, C. Western,
P. Paruchuri and S. Kraus, "Deployed ARMOR protection: the application of a
game theoretic model for security at the Los Angeles International Airport",
*AAMAS 2008* (industry track). The defender commits to randomized coverage of
the targets; the attacker observes the coverage probabilities and attacks his
best target. The strong Stackelberg equilibrium found by ARMOR's DOBSS solver
lets the defender do better than any deterministic or uniform schedule. This
version solves the compact single-attacker-type game: for each candidate
target it finds by bisection the most coverage it can get while every other
target stays no more attractive, the multiple-LPs idea of Conitzer and
Sandholm (2006), and keeps the best target for the defender.
"""

from __future__ import annotations

from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import StackelbergResult, TargetPayoffs

__all__ = ["stackelberg_security"]

_TOLERANCE = 1e-12


def _attacker(t: TargetPayoffs, c: float) -> float:
    return c * t.attacker_covered + (1 - c) * t.attacker_uncovered


def _defender(t: TargetPayoffs, c: float) -> float:
    return c * t.defender_covered + (1 - c) * t.defender_uncovered


def _needed(t: TargetPayoffs, level: float) -> float:
    """Least coverage of ``t`` that keeps the attacker's payoff there at most ``level``."""
    if level >= t.attacker_uncovered:
        return 0.0
    if level < t.attacker_covered:
        return float("inf")
    return (t.attacker_uncovered - level) / (t.attacker_uncovered - t.attacker_covered)


def stackelberg_security(
    targets: Sequence[TargetPayoffs], resources: float
) -> StackelbergResult:
    """Find the strong Stackelberg equilibrium coverage of a security game.

    Parameters
    ----------
    targets : sequence of TargetPayoffs
        At least two targets with distinct names.
    resources : float
        Positive number of defenders; at most one covers a target at a time.

    Returns
    -------
    StackelbergResult
        Coverage, attacked target, both payoffs and the uniform-coverage baseline.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> gates = [risk.TargetPayoffs("a", 1, -5, -1, 5), risk.TargetPayoffs("b", 2, -2, -1, 2)]
    >>> risk.stackelberg_security(gates, 1).attacked
    'b'
    """
    items = tuple(targets)
    if len(items) < 2 or not all(isinstance(t, TargetPayoffs) for t in items):
        raise ValueError("targets must be at least two TargetPayoffs")
    if len({t.name for t in items}) != len(items):
        raise ValueError("target names must be distinct")
    _validation.positive(resources, "resources")
    m = min(float(resources), float(len(items)))

    def total(k: int, c: float) -> float:
        level = _attacker(items[k], c)
        return c + sum(_needed(t, level) for i, t in enumerate(items) if i != k)

    best: tuple[float, int, float] | None = None
    for k in range(len(items)):
        if total(k, 0.0) > m + _TOLERANCE:
            continue
        low, high = 1.0, 1.0
        if total(k, 1.0) > m + _TOLERANCE:
            low = 0.0
            for _ in range(200):
                mid = (low + high) / 2
                low, high = (mid, high) if total(k, mid) <= m + _TOLERANCE else (low, mid)
        value = _defender(items[k], low)
        if best is None or value > best[0] + _TOLERANCE:
            best = (value, k, low)
    # Covering every target fully is always feasible when m = n, and with m < n the
    # most attractive target at zero coverage is always a feasible candidate.
    assert best is not None
    value, k, c = best
    level = _attacker(items[k], c)
    coverage = {t.name: min(1.0, _needed(t, level)) for i, t in enumerate(items) if i != k}
    coverage[items[k].name] = c
    uniform = m / len(items)
    top = max(_attacker(t, uniform) for t in items)
    uniform_value = max(
        _defender(t, uniform) for t in items if _attacker(t, uniform) >= top - _TOLERANCE
    )
    return StackelbergResult(
        {t.name: coverage[t.name] for t in items}, items[k].name, value, level, uniform_value
    )
