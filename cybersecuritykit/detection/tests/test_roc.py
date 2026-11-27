"""Tests for cybersecuritykit.detection.systems.roc and .baserate."""

import math
from statistics import NormalDist

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

detection = csk.detection


def test_confusion_counts_and_rates():
    c = detection.confusion([True, True, False, False], [True, False, False, True])
    assert c == detection.Confusion(tp=1, fp=1, tn=1, fn=1)
    assert (c.tpr, c.fpr, c.precision, c.accuracy) == (0.5, 0.5, 0.5, 0.5)
    empty = detection.confusion([], [])
    assert (empty.tpr, empty.fpr, empty.precision, empty.accuracy) == (0.0, 0.0, 1.0, 1.0)
    with pytest.raises(ValueError, match="same length"):
        detection.confusion([True], [])
    with pytest.raises(TypeError):
        detection.confusion([1], [True])


def test_roc_curve_steps_through_distinct_thresholds():
    curve = detection.roc_curve([0.9, 0.8, 0.7, 0.1], [True, False, True, False])
    assert curve.thresholds == (math.inf, 0.9, 0.8, 0.7, 0.1)
    assert curve.tpr == (0.0, 0.5, 0.5, 1.0, 1.0)
    assert curve.fpr == (0.0, 0.0, 0.5, 0.5, 1.0)
    assert curve.auc == 0.75
    ties = detection.roc_curve([1, 1], [True, False])
    assert ties.auc == 0.5


@given(st.lists(st.tuples(st.floats(-10, 10), st.booleans()), min_size=2, max_size=30))
def test_roc_auc_is_the_probability_an_attack_outscores_a_benign_case(pairs):
    scores = [s for s, _ in pairs]
    labels = [b for _, b in pairs]
    if all(labels) or not any(labels):
        return
    attacks = [s for s, b in pairs if b]
    benign = [s for s, b in pairs if not b]
    wins = sum((a > n) + 0.5 * (a == n) for a in attacks for n in benign)
    expected = wins / (len(attacks) * len(benign))
    assert abs(detection.roc_curve(scores, labels).auc - expected) < 1e-10


def test_roc_curve_rejects_bad_input():
    with pytest.raises(ValueError, match="same length"):
        detection.roc_curve([1.0], [True, False])
    with pytest.raises(ValueError, match="both"):
        detection.roc_curve([1.0, 2.0], [True, True])
    with pytest.raises(TypeError):
        detection.roc_curve(["a", 1.0], [True, False])
    with pytest.raises(TypeError):
        detection.roc_curve([True, 1.0], [True, False])
    with pytest.raises(ValueError, match="finite"):
        detection.roc_curve([math.nan, 1.0], [True, False])


def test_neyman_pearson_threshold_meets_the_false_alarm_budget():
    benign = [1.0, 2.0, 3.0, 4.0]
    assert detection.neyman_pearson_threshold(benign, 0.25) == 4.0
    assert detection.neyman_pearson_threshold(benign, 1.0) == 1.0
    assert detection.neyman_pearson_threshold(benign, 0.0) == math.inf
    with pytest.raises(ValueError, match="empty"):
        detection.neyman_pearson_threshold([], 0.1)
    with pytest.raises(ValueError):
        detection.neyman_pearson_threshold(benign, 1.5)


def test_binormal_roc_area_is_phi_of_d_over_root_two():
    for d in (0.0, 1.0, 2.5):
        curve = detection.binormal_roc(d, points=11)
        assert abs(curve.auc - NormalDist().cdf(d / math.sqrt(2))) < 1e-12
        assert curve.fpr[0] == 0.0 and curve.fpr[-1] == 1.0
        assert curve.tpr[0] == 0.0 and curve.tpr[-1] == 1.0
        assert curve.thresholds[0] == math.inf and curve.thresholds[-1] == -math.inf
    assert round(detection.binormal_roc(1.0).auc, 4) == 0.7602
    chance = detection.binormal_roc(0.0, points=5)
    assert all(abs(t - f) < 1e-12 for t, f in zip(chance.tpr, chance.fpr, strict=True))
    with pytest.raises(TypeError):
        detection.binormal_roc(True)
    with pytest.raises(TypeError):
        detection.binormal_roc("1")
    with pytest.raises(ValueError):
        detection.binormal_roc(-1.0)
    with pytest.raises(ValueError):
        detection.binormal_roc(math.inf)
    with pytest.raises(ValueError):
        detection.binormal_roc(1.0, points=1)


def test_bayesian_detection_rate_reproduces_axelsson():
    # Axelsson (2000): base rate 2e-5, perfect detection, fpr 1e-5 gives 2/3.
    result = detection.bayesian_detection_rate(2e-5, 1.0, 1e-5)
    assert round(result.p_intrusion_given_alarm, 3) == 0.667
    assert abs(result.false_per_true - 0.49999) < 1e-4
    assert result.p_benign_given_quiet == 1.0


def test_bayesian_detection_rate_edge_cases():
    silent = detection.bayesian_detection_rate(0.1, 0.0, 0.0)
    assert silent.p_intrusion_given_alarm == 0.0
    assert silent.false_per_true == 0.0
    noisy = detection.bayesian_detection_rate(0.0, 1.0, 0.5)
    assert noisy.false_per_true == math.inf
    always = detection.bayesian_detection_rate(0.5, 1.0, 1.0)
    assert always.p_benign_given_quiet == 1.0
    assert always.p_intrusion_given_alarm == 0.5
    with pytest.raises(ValueError):
        detection.bayesian_detection_rate(2.0, 1.0, 0.0)


def test_required_false_alarm_rate_inverts_bayes():
    fpr = detection.required_false_alarm_rate(2e-5, 1.0, 0.5)
    assert (
        abs(detection.bayesian_detection_rate(2e-5, 1.0, fpr).p_intrusion_given_alarm - 0.5) < 1e-10
    )
    assert detection.required_false_alarm_rate(0.5, 1.0, 0.25) == 3.0
    with pytest.raises(ValueError, match="strictly"):
        detection.required_false_alarm_rate(0.0, 1.0, 0.5)
    with pytest.raises(ValueError, match="above 0"):
        detection.required_false_alarm_rate(0.1, 1.0, 0.0)
