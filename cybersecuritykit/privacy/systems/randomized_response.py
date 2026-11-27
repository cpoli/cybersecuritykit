"""Warner's randomized response (1965).

S. L. Warner, "Randomized response: a survey technique for eliminating evasive
answer bias", *Journal of the American Statistical Association* 60(309),
63-69 (1965). Each respondent, out of sight of the interviewer, answers the
sensitive question "Am I in group A?" with probability :math:`p` and its
complement "Am I not in group A?" otherwise. The interviewer never learns
which question was answered, yet the yes rate
:math:`\\lambda = p\\pi + (1 - p)(1 - \\pi)` still identifies the group's share
:math:`\\pi`. Read today, each answer is :math:`\\ln(p / (1 - p))`-locally
differentially private.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import RandomizedResponseResult

__all__ = ["randomized_response", "warner_variance"]


def _design(p: float) -> None:
    _validation.probability(p, "p")
    if p == 0.5:
        raise ValueError("p = 1/2 makes the answers independent of the truth")


def warner_variance(pi: float, p: float, n: int) -> float:
    r"""Variance of Warner's estimator, :math:`\frac{\pi(1-\pi)}{n} + \frac{p(1-p)}{n(2p-1)^2}`.

    The first term is the sampling variance of a direct survey; the second is
    the price of the randomization.

    Parameters
    ----------
    pi : float
        True share :math:`\pi` of group A.
    p : float
        Probability of answering the sensitive question, not 1/2.
    n : int
        Number of respondents, at least 1.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.warner_variance(0.3, 0.75, 100), 5)
    0.0096
    """
    _validation.probability(pi, "pi")
    _design(p)
    _validation.integer(n, "n", minimum=1)
    return pi * (1 - pi) / n + p * (1 - p) / (n * (2 * p - 1) ** 2)


def randomized_response(
    answers: Sequence[bool], p: float, seed: int = DEFAULT_SEED
) -> RandomizedResponseResult:
    r"""Survey ``answers`` with Warner's design and estimate the share of yes.

    Parameters
    ----------
    answers : sequence of bool
        Each respondent's true membership in group A; at least one.
    p : float
        Probability that a respondent answers the direct question; ``1 - p``
        answers its complement. ``p = 1/2`` carries no information.
    seed : int, optional
        Seed of the respondents' private spinners.

    Returns
    -------
    RandomizedResponseResult

    Raises
    ------
    TypeError
        An answer that is not a bool.
    ValueError
        No answers, or ``p`` outside :math:`[0, 1]` or equal to 1/2.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> result = privacy.randomized_response([True] * 30 + [False] * 70, 0.75, seed=1)
    >>> result.true_fraction, round(result.epsilon, 3)
    (0.3, 1.099)
    """
    truth = tuple(answers)
    for a in truth:
        if type(a) is not bool:
            raise TypeError("answers must be bools")
    if not truth:
        raise ValueError("answers must not be empty")
    _design(p)
    _validation.seed(seed)
    rng = random.Random(seed)
    responses = tuple(a if rng.random() < p else not a for a in truth)
    n = len(truth)
    yes = sum(responses) / n
    estimate = (yes - (1 - p)) / (2 * p - 1)
    clipped = min(1.0, max(0.0, estimate))
    standard_error = math.sqrt(warner_variance(clipped, p, n))
    if p in (0.0, 1.0):
        epsilon = math.inf
    else:
        epsilon = abs(math.log(p / (1 - p)))
    return RandomizedResponseResult(
        responses, p, sum(truth) / n, yes, estimate, standard_error, epsilon
    )
