"""The Exploit Prediction Scoring System (Jacobs et al., 2019).

J. Jacobs, S. Romanosky, I. Adjerid and W. Baker, "Improving vulnerability
remediation through better exploit prediction", *Journal of Cybersecurity*
6(1), 2020 (presented at WEIS and Black Hat 2019); J. Jacobs et al.,
"Exploit Prediction Scoring System (EPSS)", *Digital Threats: Research and
Practice* 2(3), 2021. Instead of patching by severity, EPSS predicts the
probability that a vulnerability is exploited in the wild from features such
as public exploit code, and ranks by that. Its yardsticks are coverage (the
share of exploited vulnerabilities flagged) and efficiency (the share of
flagged vulnerabilities that are exploited). The first EPSS was a logistic
regression, as here; the features and the "wild" are synthetic, generated
from a hidden logistic model in which CVSS is only weakly predictive.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.risk.core.base import EPSSResult, SyntheticVulnerability

__all__ = ["coverage_efficiency", "epss", "synthetic_vulnerabilities"]

FEATURES = ("cvss", "exploit code", "remote")
"""tuple of str: Features of the logistic model."""

CVSS_THRESHOLD = 7.0
"""float: The common "patch everything rated High or Critical" rule EPSS is compared with."""


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1 / (1 + math.exp(-x))
    e = math.exp(x)
    return e / (1 + e)


def synthetic_vulnerabilities(
    n: int, seed: int = DEFAULT_SEED
) -> tuple[SyntheticVulnerability, ...]:
    """Generate synthetic vulnerabilities and whether each was exploited.

    The hidden model is ``logit P(exploited) = -5 + 3 [exploit code] + 1 [remote]
    + 0.15 (cvss - 5)``, with public exploit code for about 15% of them.

    Parameters
    ----------
    n : int
        Number of vulnerabilities (at least 1).
    seed : int, optional
        Seed of the generator.

    Returns
    -------
    tuple of SyntheticVulnerability

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> len(risk.synthetic_vulnerabilities(10, seed=1))
    10
    """
    _validation.integer(n, "n", 1)
    _validation.seed(seed)
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        cvss = round(min(10.0, max(0.0, rng.gauss(6.5, 2.0))), 1)
        code = rng.random() < 0.15
        remote = rng.random() < 0.6
        logit = -5 + 3 * code + 1 * remote + 0.15 * (cvss - 5)
        out.append(SyntheticVulnerability(cvss, code, remote, rng.random() < _sigmoid(logit)))
    return tuple(out)


def coverage_efficiency(flagged: Sequence[bool], exploited: Sequence[bool]) -> tuple[float, float]:
    """Return (coverage, efficiency) of a remediation strategy.

    Parameters
    ----------
    flagged : sequence of bool
        Which vulnerabilities the strategy says to fix.
    exploited : sequence of bool
        Which were exploited.

    Returns
    -------
    tuple of float
        Coverage (recall) and efficiency (precision); each is 0 when undefined.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.coverage_efficiency([True, False], [True, True])
    (0.5, 1.0)
    """
    if len(flagged) != len(exploited):
        raise ValueError("flagged and exploited must have equal length")
    hits = sum(1 for f, e in zip(flagged, exploited, strict=True) if f and e)
    total_exploited, total_flagged = sum(map(bool, exploited)), sum(map(bool, flagged))
    coverage = hits / total_exploited if total_exploited else 0.0
    efficiency = hits / total_flagged if total_flagged else 0.0
    return coverage, efficiency


def _features(v: SyntheticVulnerability) -> tuple[float, float, float]:
    return v.cvss / 10, float(v.exploit_code), float(v.remote)


def epss(
    vulnerabilities: Sequence[SyntheticVulnerability],
    threshold: float = 0.1,
    iterations: int = 2_000,
    learning_rate: float = 1.0,
) -> EPSSResult:
    """Fit a logistic exploit-prediction model and compare it with CVSS-based patching.

    Parameters
    ----------
    vulnerabilities : sequence of SyntheticVulnerability
        Training data; the same data are scored.
    threshold : float, optional
        Probability at or above which a vulnerability is flagged.
    iterations : int, optional
        Full-batch gradient-descent steps on the mean log-loss.
    learning_rate : float, optional
        Step size.

    Returns
    -------
    EPSSResult
        Weights, scores and the coverage and efficiency of both strategies.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> result = risk.epss(risk.synthetic_vulnerabilities(500, seed=1), iterations=200)
    >>> result.weights["exploit code"] > 0
    True
    """
    items = tuple(vulnerabilities)
    if not items or not all(isinstance(v, SyntheticVulnerability) for v in items):
        raise ValueError("vulnerabilities must be a non-empty sequence of SyntheticVulnerability")
    _validation.probability(threshold, "threshold")
    _validation.integer(iterations, "iterations", 1)
    _validation.positive(learning_rate, "learning_rate")
    rows = [_features(v) for v in items]
    labels = [float(v.exploited) for v in items]
    n = len(items)
    weights = [0.0, 0.0, 0.0]
    bias = 0.0
    for _ in range(iterations):
        grad = [0.0, 0.0, 0.0]
        grad_bias = 0.0
        for x, y in zip(rows, labels, strict=True):
            error = _sigmoid(bias + sum(w * f for w, f in zip(weights, x, strict=True))) - y
            grad_bias += error
            for j in range(3):
                grad[j] += error * x[j]
        bias -= learning_rate * grad_bias / n
        weights = [w - learning_rate * g / n for w, g in zip(weights, grad, strict=True)]
    scores = tuple(
        _sigmoid(bias + sum(w * f for w, f in zip(weights, x, strict=True))) for x in rows
    )
    exploited = [v.exploited for v in items]
    coverage, efficiency = coverage_efficiency([s >= threshold for s in scores], exploited)
    cvss_cov, cvss_eff = coverage_efficiency([v.cvss >= CVSS_THRESHOLD for v in items], exploited)
    return EPSSResult(
        dict(zip(FEATURES, weights, strict=True)),
        bias,
        scores,
        coverage,
        efficiency,
        cvss_cov,
        cvss_eff,
    )
