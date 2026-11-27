"""Tests for cybersecuritykit.detection.systems.iforest."""

import math

import pytest

import cybersecuritykit as csk

detection = csk.detection

CLUSTER = [(float(i % 10), float(i // 10)) for i in range(100)]


def test_average_path_length_published_values():
    # Liu, Ting and Zhou (2008), equation 1.
    assert detection.average_path_length(0) == 0.0
    assert detection.average_path_length(1) == 0.0
    assert detection.average_path_length(2) == 1.0
    assert round(detection.average_path_length(256), 3) == 10.245
    assert (
        abs(detection.average_path_length(3) - (2 * (math.log(2) + 0.5772156649) - 4 / 3)) < 1e-12
    )
    with pytest.raises(TypeError):
        detection.average_path_length(2.0)


def test_isolation_forest_is_seeded_and_bounded():
    forest = detection.isolation_forest(CLUSTER, trees=10, sample_size=64, seed=1)
    assert forest == detection.isolation_forest(CLUSTER, trees=10, sample_size=64, seed=1)
    assert forest != detection.isolation_forest(CLUSTER, trees=10, sample_size=64, seed=2)
    assert (forest.sample_size, forest.height_limit, forest.dimensions) == (64, 6, 2)
    assert all(tree.size == 64 for tree in forest.trees)

    def depth(node):
        if node.left is None:
            return 0
        assert node.left.size + node.right.size == node.size
        return 1 + max(depth(node.left), depth(node.right))

    assert all(depth(tree) <= forest.height_limit for tree in forest.trees)


def test_isolation_scores_separate_outliers():
    forest = detection.isolation_forest(CLUSTER, trees=50, seed=1)
    inside, outlier = detection.isolation_scores(forest, [(4.5, 4.5), (60.0, 60.0)])
    assert inside < 0.5 < outlier <= 1


def test_identical_points_stop_growth():
    forest = detection.isolation_forest([(1.0, 1.0)] * 4, trees=2, seed=1)
    assert all(tree.left is None and tree.size == 4 for tree in forest.trees)
    (score,) = detection.isolation_scores(forest, [(1.0, 1.0)])
    assert abs(score - 0.5) < 1e-12


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ([], ValueError),
        ([(1.0,)], ValueError),
        ([(), ()], ValueError),
        ([(1.0,), (1.0, 2.0)], ValueError),
        ([("a",), (1.0,)], TypeError),
        ([(math.inf,), (1.0,)], ValueError),
    ],
)
def test_isolation_forest_rejects_bad_data(data, error):
    with pytest.raises(error):
        detection.isolation_forest(data)


def test_isolation_rejects_bad_options():
    with pytest.raises(ValueError):
        detection.isolation_forest(CLUSTER, trees=0)
    with pytest.raises(ValueError):
        detection.isolation_forest(CLUSTER, sample_size=1)
    with pytest.raises(TypeError):
        detection.isolation_forest(CLUSTER, seed="1")
    forest = detection.isolation_forest(CLUSTER, trees=2, seed=1)
    with pytest.raises(TypeError, match="isolation_forest"):
        detection.isolation_scores((), CLUSTER)
    with pytest.raises(ValueError, match="2 coordinates"):
        detection.isolation_scores(forest, [(1.0,)])
