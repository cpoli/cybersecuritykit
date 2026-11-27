"""Interdependent security (Kunreuther and Heal, 2003).

H. Kunreuther and G. Heal, "Interdependent security", *Journal of Risk and
Uncertainty* 26(2/3), 231-249, 2003. Two agents each choose whether to invest
``c`` in protection. Without it, an agent suffers loss ``L`` directly with
probability ``p``; even with it, the other agent's failure spreads to it with
probability ``q`` (contagion, as with baggage transferred between airlines).
Investing is an equilibrium only if ``c <= p L``, not investing only if
``c >= p (1 - q) L``; between the two both are, and the agents can be stuck
not investing although investing is socially better.
"""

from __future__ import annotations

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import InterdependentSecurityResult
from cybersecuritykit.risk.utils.sampling import non_negative

__all__ = ["interdependent_security"]

PROFILES = ("II", "IN", "NI", "NN")
"""tuple of str: Action profiles (agent 1, agent 2); I = invest, N = do not invest."""


def interdependent_security(
    p: float, q: float, loss: float, cost: float
) -> InterdependentSecurityResult:
    """Solve the symmetric two-agent interdependent security game.

    Parameters
    ----------
    p : float
        Probability of a direct loss without protection.
    q : float
        Probability that an unprotected agent's loss spreads to the other.
    loss : float
        Positive size of the loss.
    cost : float
        Non-negative cost of protection.

    Returns
    -------
    InterdependentSecurityResult
        Expected costs per profile, pure Nash equilibria and the social optimum.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.interdependent_security(0.1, 0.5, 1_000, cost=120).equilibria
    ('NN',)
    """
    _validation.probability(p, "p")
    _validation.probability(q, "q")
    _validation.positive(loss, "loss")
    c = non_negative(cost, "cost")

    def own(me: str, other: str) -> float:
        spill = q * loss if other == "N" else 0.0
        if me == "I":
            return c + spill
        return p * loss + (1 - p) * spill

    costs = {prof: (own(prof[0], prof[1]), own(prof[1], prof[0])) for prof in PROFILES}

    def flip(action: str) -> str:
        return "N" if action == "I" else "I"

    equilibria = tuple(
        prof
        for prof in PROFILES
        if costs[prof][0] <= costs[flip(prof[0]) + prof[1]][0]
        and costs[prof][1] <= costs[prof[0] + flip(prof[1])][1]
    )
    optimum = min(PROFILES, key=lambda prof: sum(costs[prof]))
    return InterdependentSecurityResult(costs, equilibria, optimum)
