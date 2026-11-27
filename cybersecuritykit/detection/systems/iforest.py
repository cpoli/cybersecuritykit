"""Liu, Ting and Zhou's isolation forest.

Most anomaly detectors model the normal data and flag what does not fit.
Liu, Ting and Zhou (2008) turned this around: anomalies are few and
different, so random axis-parallel cuts isolate them in fewer steps than
normal points. The anomaly score is the average isolation depth over many
random trees, normalized by the expected depth of an unsuccessful search
in a binary search tree of the same size.
"""

import math
import random
from collections.abc import Iterable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.detection.core.base import IsolationForest, IsolationNode
from cybersecuritykit.detection.utils.inputs import check_scores

__all__ = ["average_path_length", "isolation_forest", "isolation_scores"]

_EULER = 0.5772156649


def average_path_length(n: int) -> float:
    """:math:`c(n)`, the mean unsuccessful-search depth of an ``n``-point BST.

    .. math::

        c(n) = 2 H(n-1) - \\frac{2(n-1)}{n}, \\qquad H(i) \\approx \\ln i + \\gamma,

    with :math:`c(2) = 1` and :math:`c(n) = 0` for :math:`n \\le 1`.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.average_path_length(2), round(detection.average_path_length(256), 3)
    (1.0, 10.245)
    """
    _validation.integer(n, "n")
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2 * (math.log(n - 1) + _EULER) - 2 * (n - 1) / n


def _check_data(data: Iterable[Sequence[float]]) -> tuple[tuple[float, ...], ...]:
    points = tuple(check_scores(point, "data") for point in data)
    if not points:
        raise ValueError("data must not be empty")
    width = len(points[0])
    if width == 0 or any(len(point) != width for point in points):
        raise ValueError("data points must share a non-zero number of coordinates")
    return points


def _grow(
    rng: random.Random, points: list[tuple[float, ...]], depth: int, limit: int
) -> IsolationNode:
    if depth >= limit or len(points) <= 1:
        return IsolationNode(len(points))
    spread = [
        q for q in range(len(points[0])) if max(p[q] for p in points) > min(p[q] for p in points)
    ]
    if not spread:
        return IsolationNode(len(points))
    feature = rng.choice(spread)
    low = min(p[feature] for p in points)
    high = max(p[feature] for p in points)
    split = rng.uniform(low, high)
    left = [p for p in points if p[feature] < split]
    right = [p for p in points if p[feature] >= split]
    return IsolationNode(
        len(points),
        feature,
        split,
        _grow(rng, left, depth + 1, limit),
        _grow(rng, right, depth + 1, limit),
    )


def isolation_forest(
    data: Iterable[Sequence[float]],
    *,
    trees: int = 100,
    sample_size: int = 256,
    seed: int = DEFAULT_SEED,
) -> IsolationForest:
    """Grow random isolation trees on subsamples of ``data``.

    Parameters
    ----------
    data : iterable of sequence of float
        Points of equal dimension.
    trees : int, optional
        Number of trees, at least 1.
    sample_size : int, optional
        :math:`\\psi`, points per tree, at least 2; capped at the data size.
    seed : int, optional
        Seed of the subsamples and the cuts.

    Returns
    -------
    IsolationForest

    References
    ----------
    F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation forest", *IEEE
    International Conference on Data Mining (ICDM)*, 413-422, 2008.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> forest = detection.isolation_forest([(0.0,), (1.0,), (2.0,)], trees=3, seed=1)
    >>> forest.sample_size, forest.height_limit, len(forest.trees)
    (3, 2, 3)
    """
    points = _check_data(data)
    _validation.integer(trees, "trees", minimum=1)
    _validation.integer(sample_size, "sample_size", minimum=2)
    _validation.seed(seed)
    if len(points) < 2:
        raise ValueError("data must hold at least two points")
    psi = min(sample_size, len(points))
    limit = math.ceil(math.log2(psi))
    rng = random.Random(seed)
    roots = tuple(_grow(rng, rng.sample(points, psi), 0, limit) for _ in range(trees))
    return IsolationForest(roots, psi, limit, len(points[0]))


def _path(node: IsolationNode, point: tuple[float, ...]) -> float:
    depth = 0
    while node.left is not None and node.right is not None:
        node = node.left if point[node.feature] < node.split else node.right
        depth += 1
    return depth + average_path_length(node.size)


def isolation_scores(forest: IsolationForest, data: Iterable[Sequence[float]]) -> tuple[float, ...]:
    """Anomaly scores :math:`s(x) = 2^{-E[h(x)]/c(\\psi)}`, in (0, 1].

    Scores near 1 mark anomalies; scores well below 0.5 mark normal points.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> cluster = [(float(i % 10), float(i // 10)) for i in range(100)]
    >>> forest = detection.isolation_forest(cluster, trees=50, seed=1)
    >>> inside, outlier = detection.isolation_scores(forest, [(4.5, 4.5), (60.0, 60.0)])
    >>> inside < 0.5 < outlier
    True
    """
    if not isinstance(forest, IsolationForest):
        raise TypeError("forest must come from isolation_forest()")
    points = _check_data(data)
    if len(points[0]) != forest.dimensions:
        raise ValueError(f"data points must have {forest.dimensions} coordinates")
    norm = average_path_length(forest.sample_size)
    return tuple(
        2 ** (-sum(_path(tree, point) for tree in forest.trees) / len(forest.trees) / norm)
        for point in points
    )
