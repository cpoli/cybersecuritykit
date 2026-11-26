"""Attack trees (Schneier, 1999).

B. Schneier, "Attack trees", *Dr. Dobb's Journal* 24(12), December 1999. The
root is the attacker's goal, AND nodes are steps that must all succeed and OR
nodes are alternatives. Schneier propagated values up the tree (OR takes the
cheapest child, AND the sum); this version enumerates the minimal attacks
instead, so a step shared by two branches is paid for once.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping

from cybersecuritykit.risk.core.base import AttackScenario, AttackTreeResult, BasicEvent, Gate
from cybersecuritykit.risk.systems.fault_tree import minimal_cut_sets

__all__ = ["cheapest_attack"]


def cheapest_attack(
    tree: BasicEvent | Gate,
    costs: Mapping[str, float],
    impossible: Collection[str] = (),
) -> AttackTreeResult:
    """Find the cheapest possible attack in an attack tree.

    Parameters
    ----------
    tree : BasicEvent or Gate
        The attacker's goal.
    costs : mapping of str to float
        The non-negative cost of every leaf.
    impossible : collection of str, optional
        Leaves the attacker cannot carry out (Schneier's "impossible" nodes).

    Returns
    -------
    AttackTreeResult
        The cheapest possible attack and every scenario, cheapest first.

    Raises
    ------
    ValueError
        A leaf has no cost or a negative one, or ``impossible`` names an unknown leaf.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> pick, cut = risk.BasicEvent("pick"), risk.BasicEvent("cut")
    >>> risk.cheapest_attack(risk.Gate("or", (pick, cut)), {"pick": 30, "cut": 10}).attack
    frozenset({'cut'})
    """
    scenarios_sets = minimal_cut_sets(tree)
    leaves = frozenset().union(*scenarios_sets)
    blocked = frozenset(impossible)
    if not blocked <= leaves:
        raise ValueError(f"impossible names unknown leaves: {sorted(blocked - leaves)}")
    for name in leaves:
        value = costs.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not value >= 0:
            raise ValueError(f"leaf {name!r} needs a non-negative cost")
    scenarios = sorted(
        (
            AttackScenario(s, float(math.fsum(costs[n] for n in s)), not s & blocked)
            for s in scenarios_sets
        ),
        key=lambda s: (s.cost, sorted(s.leaves)),
    )
    best = next((s for s in scenarios if s.possible), None)
    if best is None:
        return AttackTreeResult(None, math.inf, tuple(scenarios))
    return AttackTreeResult(best.leaves, best.cost, tuple(scenarios))
