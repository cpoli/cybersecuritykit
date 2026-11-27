"""Tests for cybersecuritykit.detection.systems.correlation."""

import math

import pytest

import cybersecuritykit as csk

detection = csk.detection


def _alert(t, src="198.51.100.7", dst="203.0.113.10", dport=22, kind="scan", sensor="snort"):
    return detection.Alert(float(t), src, dst, dport, kind, sensor)


def test_alert_similarity_feature_scores():
    a = _alert(0)
    assert detection.alert_similarity(a, a) == 1.0
    # Same /24 destination scores 0.5: (3 + 1 + 1 + 1 + 2) / 9 = 8/9.
    assert abs(detection.alert_similarity(a, _alert(0, dst="203.0.113.11")) - 8 / 9) < 1e-12
    # Different /24 everywhere, other port and kind, same time: 2 / 9.
    far = _alert(0, src="192.0.2.1", dst="198.51.100.1", dport=80, kind="web")
    assert abs(detection.alert_similarity(a, far) - 2 / 9) < 1e-12
    later = detection.alert_similarity(
        a, _alert(60), weights={"src": 0, "dst": 0, "dport": 0, "kind": 0}
    )
    assert abs(later - math.exp(-1)) < 1e-12
    assert detection.alert_similarity(a, _alert(30), tau=30.0, minimums={"time": 0.5}) == 0.0
    assert detection.alert_similarity(a, _alert(1), minimums={"time": 0.5, "src": 1}) > 0.9
    assert set(detection.ALERT_FEATURES) == {"src", "dst", "dport", "kind", "time"}


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"weights": {"user": 1.0}}, ValueError),
        ({"weights": {"src": -1.0}}, ValueError),
        ({"weights": {"src": True}}, ValueError),
        ({"minimums": {"src": "1"}}, ValueError),
        ({"weights": dict.fromkeys(("src", "dst", "dport", "kind", "time"), 0)}, ValueError),
        ({"tau": 0.0}, ValueError),
    ],
)
def test_alert_similarity_rejects_bad_options(kwargs, error):
    with pytest.raises(error):
        detection.alert_similarity(_alert(0), _alert(1), **kwargs)


def test_alert_similarity_rejects_non_alerts():
    with pytest.raises(TypeError):
        detection.alert_similarity(_alert(0), "alert")


def test_correlation_fuses_a_scan_across_sensors():
    stream = [_alert(t, dst=f"203.0.113.{10 + t}") for t in range(5)]
    stream += [_alert(t + 0.5, sensor="bro") for t in range(2)]
    stream.append(_alert(9, src="192.0.2.50", dst="203.0.113.80", dport=80, kind="web"))
    result = detection.correlate_alerts(reversed(stream))
    assert result.alerts == 8 and len(result.meta_alerts) == 2
    assert abs(result.reduction - 0.75) < 1e-12
    scan, web = result.meta_alerts
    assert scan.sources == ("198.51.100.7",)
    assert scan.sensors == ("bro", "snort")
    assert len(scan.targets) == 5
    assert (scan.start, scan.end) == (0.0, 4.0)
    assert web.sources == ("192.0.2.50",)


def test_correlation_threshold_extremes():
    stream = [_alert(t, dst=f"203.0.113.{10 + t}") for t in range(4)]
    assert len(detection.correlate_alerts(stream, threshold=1.0).meta_alerts) == 4
    assert len(detection.correlate_alerts(stream, threshold=0.0).meta_alerts) == 1
    vetoed = detection.correlate_alerts(stream, minimums={"dst": 1.0})
    assert len(vetoed.meta_alerts) == 4
    empty = detection.correlate_alerts([])
    assert (empty.alerts, empty.reduction, empty.meta_alerts) == (0, 0.0, ())
    with pytest.raises(ValueError):
        detection.correlate_alerts(stream, threshold=1.5)
    with pytest.raises(TypeError):
        detection.correlate_alerts([None])
