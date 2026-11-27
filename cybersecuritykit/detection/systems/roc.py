"""Scoring a detector: confusion counts, ROC curves and Neyman-Pearson thresholds.

A detector that outputs a score is a family of detectors, one per threshold.
Peterson, Birdsall and Fox (1954) plotted the whole family as the receiver
operating characteristic: detection rate against false-alarm rate. Neyman
and Pearson (1933) had already shown that fixing the false-alarm rate and
maximizing detection is the right question to ask of a test.
"""

import math
from collections.abc import Iterable, Sequence
from statistics import NormalDist

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import Confusion, RocCurve
from cybersecuritykit.detection.utils.inputs import check_bools, check_scores

__all__ = ["binormal_roc", "confusion", "neyman_pearson_threshold", "roc_curve"]


def confusion(predicted: Iterable[bool], actual: Iterable[bool]) -> Confusion:
    """Count a detector's decisions against the truth.

    Parameters
    ----------
    predicted : iterable of bool
        ``True`` where the detector alarmed.
    actual : iterable of bool
        ``True`` where there really was an attack; same length.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> c = detection.confusion([True, True, False, False], [True, False, False, True])
    >>> c, c.tpr, c.fpr
    (Confusion(tp=1, fp=1, tn=1, fn=1), 0.5, 0.5)
    """
    alarms = check_bools(predicted, "predicted")
    truth = check_bools(actual, "actual")
    if len(alarms) != len(truth):
        raise ValueError("predicted and actual must have the same length")
    pairs = list(zip(alarms, truth, strict=True))
    return Confusion(
        tp=pairs.count((True, True)),
        fp=pairs.count((True, False)),
        tn=pairs.count((False, False)),
        fn=pairs.count((False, True)),
    )


def roc_curve(scores: Sequence[float], labels: Sequence[bool]) -> RocCurve:
    """The empirical ROC of a scoring detector that alarms when ``score >= threshold``.

    Thresholds run over the distinct scores, highest first, so tied scores
    move the curve diagonally together.

    Parameters
    ----------
    scores : sequence of float
        Higher means more suspicious.
    labels : sequence of bool
        ``True`` for attacks; both classes must be present.

    Returns
    -------
    RocCurve

    References
    ----------
    W. W. Peterson, T. G. Birdsall and W. C. Fox, "The theory of signal
    detectability", *Transactions of the IRE PGIT* 4(4), 171-212, 1954.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> curve = detection.roc_curve([0.9, 0.8, 0.7, 0.1], [True, False, True, False])
    >>> curve.tpr, curve.fpr, curve.auc
    ((0.0, 0.5, 0.5, 1.0, 1.0), (0.0, 0.0, 0.5, 0.5, 1.0), 0.75)
    """
    values = check_scores(scores)
    truth = check_bools(labels, "labels")
    if len(values) != len(truth):
        raise ValueError("scores and labels must have the same length")
    positives = sum(truth)
    negatives = len(truth) - positives
    if not positives or not negatives:
        raise ValueError("labels must contain both attacks and benign cases")
    thresholds = [math.inf, *sorted(set(values), reverse=True)]
    tpr, fpr = [], []
    for threshold in thresholds:
        hits = [label for score, label in zip(values, truth, strict=True) if score >= threshold]
        tpr.append(sum(hits) / positives)
        fpr.append((len(hits) - sum(hits)) / negatives)
    auc = sum((fpr[i + 1] - fpr[i]) * (tpr[i + 1] + tpr[i]) / 2 for i in range(len(fpr) - 1))
    return RocCurve(tuple(thresholds), tuple(fpr), tuple(tpr), auc)


def neyman_pearson_threshold(benign_scores: Sequence[float], alpha: float) -> float:
    """The lowest threshold whose false-alarm rate on ``benign_scores`` is at most ``alpha``.

    Neyman and Pearson's recipe: fix the size of the test, then take the most
    powerful test of that size. For a single score the most powerful test is
    the lowest admissible threshold.

    Parameters
    ----------
    benign_scores : sequence of float
        Scores of known-benign events, at least one.
    alpha : float
        The tolerated false-alarm rate, in [0, 1].

    Returns
    -------
    float
        One of the benign scores, or ``inf`` if every benign score would
        exceed the budget.

    References
    ----------
    J. Neyman and E. S. Pearson, "On the problem of the most efficient tests
    of statistical hypotheses", *Philosophical Transactions of the Royal
    Society A* 231, 289-337, 1933.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.neyman_pearson_threshold([1.0, 2.0, 3.0, 4.0], 0.25)
    4.0
    """
    values = check_scores(benign_scores, "benign_scores")
    if not values:
        raise ValueError("benign_scores must not be empty")
    _validation.probability(alpha, "alpha")
    for threshold in sorted(set(values)):
        if sum(score >= threshold for score in values) / len(values) <= alpha:
            return threshold
    return math.inf


def binormal_roc(d_prime: float, points: int = 101) -> RocCurve:
    """The ROC of a detector whose scores are N(0, 1) when benign and N(d', 1) under attack.

    The equal-variance binormal model of signal detection theory. The area
    under the curve is :math:`\\Phi(d'/\\sqrt 2)`, the probability that an
    attack outscores a benign event.

    Parameters
    ----------
    d_prime : float
        Separation of the two means in standard deviations, at least zero.
    points : int, optional
        Points on the curve, at least 2, spaced evenly in false-alarm rate.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> round(detection.binormal_roc(1.0).auc, 4)
    0.7602
    """
    if isinstance(d_prime, bool) or not isinstance(d_prime, (int, float)):
        raise TypeError("d_prime must be a real number")
    if not 0 <= d_prime < math.inf:
        raise ValueError("d_prime must be finite and at least zero")
    _validation.integer(points, "points", minimum=2)
    unit = NormalDist()
    fpr = tuple(i / (points - 1) for i in range(points))
    thresholds = tuple(
        math.inf if f == 0 else -math.inf if f == 1 else unit.inv_cdf(1 - f) for f in fpr
    )
    tpr = tuple(
        0.0 if t == math.inf else 1.0 if t == -math.inf else 1 - unit.cdf(t - d_prime)
        for t in thresholds
    )
    return RocCurve(thresholds, fpr, tpr, unit.cdf(d_prime / math.sqrt(2)))
