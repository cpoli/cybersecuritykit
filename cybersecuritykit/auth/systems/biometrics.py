"""Iris recognition as a test of statistical independence (Daugman, 1993).

J. G. Daugman, "High Confidence Visual Recognition of Persons by a Test of
Statistical Independence", IEEE Trans. PAMI 15(11), 1993, pp. 1148-1161.
Daugman encodes an iris as a bit string and compares two codes by their
fractional Hamming distance. Codes from different eyes behave like
independent coin flips, so impostor distances follow a binomial distribution
centred on one half with about 249 effective degrees of freedom (his later
fits); codes from the same eye differ only by noise. The decision threshold
then trades false accepts against false rejects. The toy draws the bits
directly from those two binomial models instead of from images.
"""

import math
import random
from collections.abc import Sequence
from fractions import Fraction

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import BiometricScores, EqualErrorRate, ErrorRates
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = ["daugman_false_match", "equal_error_rate", "far_frr", "iris_scores"]

DEGREES_OF_FREEDOM = 249


def _distance(rng: random.Random, dof: int, flip: float) -> float:
    return sum(rng.random() < flip for _ in range(dof)) / dof


def iris_scores(
    n_genuine: int,
    n_impostor: int,
    *,
    dof: int = DEGREES_OF_FREEDOM,
    noise: float = 0.1,
    seed: int = DEFAULT_SEED,
) -> BiometricScores:
    """Simulate genuine and impostor iris-code comparisons.

    An impostor comparison flips each of ``dof`` independent bits with
    probability one half; a genuine one with probability ``noise``.

    Parameters
    ----------
    n_genuine, n_impostor : int
        Number of comparisons of each kind, at least 1.
    dof : int, optional
        Independent bits per code, at least 1.
    noise : float, optional
        Bit error rate between two captures of the same eye, at most 0.5.
    seed : int, optional
        Seed of the generator.

    Returns
    -------
    BiometricScores
        The fractional Hamming distances.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> scores = auth.iris_scores(50, 50, seed=1)
    >>> max(scores.genuine) < min(scores.impostor)
    True
    """
    _validation.integer(n_genuine, "n_genuine", minimum=1)
    _validation.integer(n_impostor, "n_impostor", minimum=1)
    _validation.integer(dof, "dof", minimum=1)
    _validation.probability(noise, "noise")
    if noise > 0.5:
        raise ValueError("noise must be at most 0.5")
    _validation.seed(seed)
    rng = random.Random(seed)
    genuine = tuple(_distance(rng, dof, noise) for _ in range(n_genuine))
    impostor = tuple(_distance(rng, dof, 0.5) for _ in range(n_impostor))
    return BiometricScores(genuine, impostor)


def far_frr(scores: BiometricScores, thresholds: Sequence[float]) -> ErrorRates:
    """False accept and false reject rates when a match means distance at most a threshold.

    Parameters
    ----------
    scores : BiometricScores
        Simulated comparisons.
    thresholds : sequence of float
        Thresholds in ``[0, 1]``, at least one.

    Returns
    -------
    ErrorRates
        The two error rates at each threshold.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> rates = auth.far_frr(auth.iris_scores(50, 50, seed=1), [0.32])
    >>> rates.far, rates.frr
    ((0.0,), (0.0,))
    """
    if not thresholds:
        raise ValueError("thresholds must not be empty")
    for t in thresholds:
        _validation.probability(t, "threshold")
    far = tuple(sum(s <= t for s in scores.impostor) / len(scores.impostor) for t in thresholds)
    frr = tuple(sum(s > t for s in scores.genuine) / len(scores.genuine) for t in thresholds)
    return ErrorRates(tuple(thresholds), far, frr)


def equal_error_rate(scores: BiometricScores) -> EqualErrorRate:
    """The observed threshold where the false accept and false reject rates are closest.

    Parameters
    ----------
    scores : BiometricScores
        Simulated comparisons.

    Returns
    -------
    EqualErrorRate
        The lowest observed distance minimizing ``|far - frr|``, and both rates there.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.equal_error_rate(auth.iris_scores(50, 50, seed=1)).far
    0.0
    """
    candidates = sorted(set(scores.genuine) | set(scores.impostor))
    rates = far_frr(scores, candidates)
    best = min(range(len(candidates)), key=lambda i: abs(rates.far[i] - rates.frr[i]))
    return EqualErrorRate(candidates[best], rates.far[best], rates.frr[best])


def daugman_false_match(threshold: float, dof: int = DEGREES_OF_FREEDOM) -> float:
    """Probability that an impostor comparison falls at or below a threshold.

    .. math::

       P(\\mathrm{HD} \\le \\tau) = 2^{-N} \\sum_{i=0}^{\\lfloor \\tau N \\rfloor} \\binom{N}{i}.

    Parameters
    ----------
    threshold : float
        Fractional Hamming distance :math:`\\tau` in ``[0, 1]``.
    dof : int, optional
        Independent bits :math:`N`, at least 1.

    Returns
    -------
    float
        The binomial tail, computed exactly before rounding to a float.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.daugman_false_match(0.32) < 1e-8
    True
    """
    _validation.probability(threshold, "threshold")
    _validation.integer(dof, "dof", minimum=1)
    top = math.floor(threshold * dof)
    return float(Fraction(sum(math.comb(dof, i) for i in range(top + 1)), 2**dof))
