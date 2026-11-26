"""Guessing metrics for password distributions (Bonneau, 2012).

J. Bonneau, "The science of guessing: analyzing an anonymized corpus of 70
million passwords", *IEEE Symposium on Security and Privacy 2012*,
pp. 538-552. Shannon entropy says little about how fast an attacker who
guesses the most popular passwords first succeeds. Bonneau's partial
guessing metrics measure that directly: :math:`\\beta`-success rate (the mass
of the :math:`\\beta` most likely passwords) and :math:`\\alpha`-guesswork
(the expected work to break a fraction :math:`\\alpha` of accounts), both
converted to bits so that a uniform distribution over :math:`2^k`
passwords scores :math:`k` on every metric.
"""

import math
from collections import Counter
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import GuessingMetrics

__all__ = [
    "guessing_metrics",
    "guesswork_bits",
    "min_entropy",
    "shannon_entropy",
    "success_rate_bits",
]


def _sorted_counts(counts: Iterable[int]) -> list[int]:
    values = sorted(counts, reverse=True)
    if not values:
        raise ValueError("counts must not be empty")
    for c in values:
        _validation.integer(c, "counts", minimum=1)
    return values


def shannon_entropy(counts: Iterable[int]) -> float:
    """Shannon entropy :math:`H_1 = -\\sum_i p_i \\log_2 p_i` of a frequency list.

    Parameters
    ----------
    counts : iterable of int
        Positive counts, one per distinct password.

    Returns
    -------
    float
        Entropy in bits.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.shannon_entropy([1, 1, 1, 1])
    2.0
    """
    values = _sorted_counts(counts)
    total = sum(values)
    return -sum(c / total * math.log2(c / total) for c in values)


def min_entropy(counts: Iterable[int]) -> float:
    """Min-entropy :math:`H_\\infty = -\\log_2 p_1`: how guessable the top password is.

    Parameters
    ----------
    counts : iterable of int
        Positive counts, one per distinct password.

    Returns
    -------
    float
        Min-entropy in bits.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.min_entropy([2, 1, 1])
    1.0
    """
    values = _sorted_counts(counts)
    return math.log2(sum(values) / values[0])


def success_rate_bits(counts: Iterable[int], beta: int) -> float:
    """Effective key length of the :math:`\\beta`-success rate.

    .. math::

       \\lambda_\\beta = \\sum_{i=1}^{\\beta} p_i, \\qquad
       \\tilde\\lambda_\\beta = \\log_2 \\frac{\\beta}{\\lambda_\\beta}

    Parameters
    ----------
    counts : iterable of int
        Positive counts, one per distinct password.
    beta : int
        Guesses allowed per account, at least 1 (an online attacker's lockout limit).

    Returns
    -------
    float
        :math:`\\tilde\\lambda_\\beta` in bits.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.success_rate_bits([1] * 16, 2)
    4.0
    """
    values = _sorted_counts(counts)
    _validation.integer(beta, "beta", minimum=1)
    return math.log2(beta * sum(values) / sum(values[:beta]))


def guesswork_bits(counts: Iterable[int], alpha: float) -> float:
    """Effective key length of the :math:`\\alpha`-guesswork.

    With :math:`\\mu_\\alpha` the fewest guesses whose mass
    :math:`\\lambda_{\\mu_\\alpha}` reaches :math:`\\alpha`:

    .. math::

       G_\\alpha = (1 - \\lambda_{\\mu_\\alpha}) \\mu_\\alpha + \\sum_{i=1}^{\\mu_\\alpha} i p_i,
       \\qquad
       \\tilde G_\\alpha = \\log_2\\left(\\frac{2 G_\\alpha}{\\lambda_{\\mu_\\alpha}} - 1\\right)
       + \\log_2 \\frac{1}{2 - \\lambda_{\\mu_\\alpha}}

    Parameters
    ----------
    counts : iterable of int
        Positive counts, one per distinct password.
    alpha : float
        Fraction of accounts the attacker wants, in :math:`(0, 1]`.

    Returns
    -------
    float
        :math:`\\tilde G_\\alpha` in bits.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.guesswork_bits([1] * 8, 0.5)
    3.0
    """
    values = _sorted_counts(counts)
    _validation.probability(alpha, "alpha")
    if alpha == 0:
        raise ValueError("alpha must be positive")
    total = sum(values)
    covered = mu = 0
    work = 0.0
    while covered < alpha * total:
        covered += values[mu]
        mu += 1
        work += mu * values[mu - 1] / total
    lam = covered / total
    g = (1 - lam) * mu + work
    return math.log2(2 * g / lam - 1) + math.log2(1 / (2 - lam))


def guessing_metrics(
    passwords: Iterable[str], *, alpha: float = 0.5, beta: int = 10
) -> GuessingMetrics:
    """Every metric for an observed sample of passwords.

    Parameters
    ----------
    passwords : iterable of str
        One password per account.
    alpha : float, optional
        Fraction for :func:`guesswork_bits`.
    beta : int, optional
        Guesses for :func:`success_rate_bits`.

    Returns
    -------
    GuessingMetrics
        Shannon entropy, min-entropy, :math:`\\tilde\\lambda_\\beta` and :math:`\\tilde G_\\alpha`.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> m = auth.guessing_metrics(["a", "a", "b", "c"], alpha=0.5, beta=1)
    >>> m.min_entropy, m.success_rate
    (1.0, 1.0)
    """
    counts = Counter(passwords)
    values = list(counts.values())
    return GuessingMetrics(
        shannon_entropy(values),
        min_entropy(values),
        success_rate_bits(values, beta),
        guesswork_bits(values, alpha),
        alpha,
        beta,
        sum(values),
    )
