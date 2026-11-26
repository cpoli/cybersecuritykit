"""Optimal security investment (Gordon and Loeb, 2002).

L. A. Gordon and M. P. Loeb, "The economics of information security
investment", *ACM Transactions on Information and System Security* 5(4),
438-457, 2002. A firm faces a loss ``L`` that a threat realizes with
vulnerability ``v``; investing ``z`` lowers the breach probability to
``S(z, v)``. For two broad classes of breach functions,
``S_I = v / (alpha z + 1)^beta`` and ``S_II = v^(alpha z + 1)``, the investment
that maximizes the expected net benefit ``(v - S(z, v)) L - z`` is always
below ``v L / e``: a firm should spend at most about 37% of its expected loss.
"""

from __future__ import annotations

import math

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import GordonLoebResult

__all__ = ["BREACH_CLASSES", "breach_probability", "gordon_loeb"]

BREACH_CLASSES = ("I", "II")
"""tuple of str: Gordon and Loeb's two classes of security breach probability functions."""


def _check(v: float, alpha: float, beta: float, breach_class: str) -> None:
    if breach_class not in BREACH_CLASSES:
        raise ValueError(f"breach_class must be one of {BREACH_CLASSES}")
    _validation.probability(v, "v")
    if v == 0 or (breach_class == "II" and v == 1):
        raise ValueError("v must be in (0, 1] for class I and in (0, 1) for class II")
    _validation.positive(alpha, "alpha")
    _validation.positive(beta, "beta")


def breach_probability(
    z: float, v: float, alpha: float, beta: float = 1.0, breach_class: str = "I"
) -> float:
    """Return the breach probability ``S(z, v)`` after investing ``z``.

    Parameters
    ----------
    z : float
        Non-negative investment.
    v : float
        Vulnerability without investment, in (0, 1].
    alpha, beta : float
        Positive productivity parameters (``beta`` is used by class I only).
    breach_class : {"I", "II"}
        Which breach function to use.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.breach_probability(100, 0.5, alpha=0.01)
    0.25
    """
    _check(v, alpha, beta, breach_class)
    if isinstance(z, bool) or not isinstance(z, (int, float)) or not 0 <= z < math.inf:
        raise ValueError("z must be a non-negative finite number")
    if breach_class == "I":
        return float(v / (alpha * z + 1) ** beta)
    return float(v ** (alpha * z + 1))


def gordon_loeb(
    v: float, loss: float, alpha: float, beta: float = 1.0, breach_class: str = "I"
) -> GordonLoebResult:
    """Find the investment that maximizes the expected net benefit of security.

    The first-order condition has a closed form for both classes:
    ``z* = ((alpha beta v L)^(1/(beta+1)) - 1) / alpha`` for class I and
    ``z* = -ln(-alpha L v ln v) / (alpha ln v)`` for class II, clipped at 0.

    Parameters
    ----------
    v : float
        Vulnerability, in (0, 1] (class I) or (0, 1) (class II).
    loss : float
        Positive loss from a breach.
    alpha, beta : float
        Positive productivity parameters (``beta`` is used by class I only).
    breach_class : {"I", "II"}
        Which breach function to use.

    Returns
    -------
    GordonLoebResult
        The optimal investment, the breach probability and the net benefit.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> round(risk.gordon_loeb(0.5, 1_000, alpha=0.01).investment, 2)
    123.61
    """
    _check(v, alpha, beta, breach_class)
    _validation.positive(loss, "loss")
    if breach_class == "I":
        z = ((alpha * beta * v * loss) ** (1 / (beta + 1)) - 1) / alpha
    else:
        z = -math.log(-alpha * loss * v * math.log(v)) / (alpha * math.log(v))
    z = max(z, 0.0)
    s = breach_probability(z, v, alpha, beta, breach_class)
    return GordonLoebResult(z, s, (v - s) * loss - z, v * loss / math.e)
