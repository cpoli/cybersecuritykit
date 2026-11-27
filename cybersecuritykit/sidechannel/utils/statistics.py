"""Small statistics helpers shared by the power, cache and leakage-assessment models."""

import math
from collections.abc import Sequence

__all__: list[str] = [
    "centered",
    "hamming_weight",
    "inverse",
    "mean",
    "pearson",
    "variance",
    "welch_t",
]


def hamming_weight(value: int) -> int:
    """Number of set bits of a non-negative integer, the standard power-leakage model.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils.statistics import hamming_weight
    >>> hamming_weight(0b1011)
    3
    """
    return bin(value).count("1")


def mean(values: Sequence[float]) -> float:
    """Arithmetic mean of a non-empty sequence."""
    return math.fsum(values) / len(values)


def variance(values: Sequence[float]) -> float:
    """Unbiased sample variance of a sequence of at least two values."""
    m = mean(values)
    return math.fsum((v - m) ** 2 for v in values) / (len(values) - 1)


def pearson(x: Sequence[float], y: Sequence[float]) -> float:
    """Pearson correlation coefficient; ``0.0`` when either sequence is constant.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils.statistics import pearson
    >>> pearson([1, 2, 3], [2, 4, 7]) > 0.99
    True
    """
    mx, my = mean(x), mean(y)
    sxy = math.fsum((a - mx) * (b - my) for a, b in zip(x, y, strict=True))
    sxx = math.fsum((a - mx) ** 2 for a in x)
    syy = math.fsum((b - my) ** 2 for b in y)
    if sxx == 0 or syy == 0:
        return 0.0
    return sxy / math.sqrt(sxx * syy)


def welch_t(a: Sequence[float], b: Sequence[float]) -> float:
    r"""Welch's two-sample t statistic, the test behind TVLA.

    .. math::

       t = \frac{\bar a - \bar b}{\sqrt{s_a^2 / n_a + s_b^2 / n_b}}

    Returns ``0.0`` when both samples have zero variance.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils.statistics import welch_t
    >>> welch_t([1.0, 2.0, 3.0], [1.0, 2.0, 3.0])
    0.0
    """
    se = math.sqrt(variance(a) / len(a) + variance(b) / len(b))
    if se == 0:
        return 0.0
    return (mean(a) - mean(b)) / se


def centered(values: Sequence[float]) -> list[float]:
    """``values`` minus their mean, the first step of every correlation."""
    m = mean(values)
    return [v - m for v in values]


def inverse(matrix: Sequence[Sequence[float]]) -> list[list[float]]:
    """Inverse of a square, non-singular matrix by Gauss-Jordan elimination with pivoting.

    Raises
    ------
    ValueError
        The matrix is singular.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils.statistics import inverse
    >>> inverse([[2.0, 0.0], [0.0, 4.0]])
    [[0.5, 0.0], [0.0, 0.25]]
    """
    size = len(matrix)
    rows = [
        [float(v) for v in row] + [float(i == j) for j in range(size)]
        for i, row in enumerate(matrix)
    ]
    for col in range(size):
        pivot = max(range(col, size), key=lambda r: abs(rows[r][col]))
        if abs(rows[pivot][col]) < 1e-12:
            raise ValueError("matrix is singular")
        rows[col], rows[pivot] = rows[pivot], rows[col]
        head = rows[col][col]
        rows[col] = [v / head for v in rows[col]]
        for r in range(size):
            if r != col and rows[r][col]:
                factor = rows[r][col]
                rows[r] = [a - factor * b for a, b in zip(rows[r], rows[col], strict=True)]
    return [row[size:] for row in rows]
