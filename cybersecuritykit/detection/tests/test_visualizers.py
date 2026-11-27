"""Smoke tests for cybersecuritykit.detection.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt
import pytest

import cybersecuritykit as csk
from cybersecuritykit.detection.visualizers import (
    plot_base_rate,
    plot_cusum,
    plot_meta_alerts,
    plot_roc,
    plot_scores,
    plot_search_steps,
    plot_trw,
)

detection = csk.detection
network = csk.network


def teardown_function():
    plt.close("all")


def test_roc_draws_chance_and_one_line_per_curve():
    curves = [detection.binormal_roc(1.0, points=11), detection.binormal_roc(2.0, points=11)]
    ax = plot_roc(curves, labels=["d=1", "d=2"])
    assert isinstance(ax, matplotlib.axes.Axes)
    assert len(ax.lines) == 3
    assert ax.get_legend().get_texts()[1].get_text().startswith("d=1 (AUC 0.760")
    assert len(plot_roc(curves[:1]).lines) == 2
    with pytest.raises(ValueError, match="labels"):
        plot_roc(curves, labels=["one"])


def test_base_rate_uses_a_log_axis_and_the_given_axes():
    _, ax = plt.subplots()
    assert plot_base_rate([1e-5, 1e-3], [1e-6, 1e-5, 1e-4], ax=ax) is ax
    assert ax.get_xscale() == "log"
    assert len(ax.lines) == 3
    with pytest.raises(ValueError, match="fprs"):
        plot_base_rate([1e-5], [])
    with pytest.raises(ValueError, match="fprs"):
        plot_base_rate([1e-5], [0.0, 0.1])


def test_cusum_marks_the_alarm_only_when_raised():
    normal = network.benign_traffic(10.0, 5.0, seed=1)
    quiet = plot_cusum(detection.syn_fin_cusum(normal))
    flood = network.syn_flood_traffic("203.0.113.10", start=5.0, duration=3.0, rate=50.0, seed=2)
    loud = plot_cusum(detection.syn_fin_cusum(network.merge_traffic(normal, flood)))
    assert len(loud.lines) == len(quiet.lines) + 1


def test_trw_colours_each_walk_by_its_verdict():
    scan = network.scan_traffic(
        "198.51.100.7", [network.host_address(2, i) for i in range(20, 30)], [445], seed=1
    )
    traffic = network.merge_traffic(network.benign_traffic(10.0, 5.0, seed=1), scan)
    result = detection.threshold_random_walk(traffic)
    ax = plot_trw(result)
    assert ax.get_yscale() == "log"
    assert len(ax.lines) == len(result.decisions) + 2
    colours = {line.get_color() for line in ax.lines[: len(result.decisions)]}
    assert "#dc2626" in colours and len(colours) >= 2


def test_scores_histogram_and_threshold():
    ax = plot_scores([0.1, 0.2, 0.9], [False, False, True], threshold=0.5, bins=4)
    assert len(ax.lines) == 1
    assert len(ax.patches) == 8
    flat = plot_scores([0.3, 0.3], [False, True])
    assert len(flat.lines) == 0
    with pytest.raises(ValueError, match="equal length"):
        plot_scores([], [])
    with pytest.raises(ValueError, match="equal length"):
        plot_scores([0.1], [True, False])


def test_search_steps_bars():
    text = b"here is a simple example"
    results = [detection.naive_search(b"example", text), detection.boyer_moore(b"example", text)]
    ax = plot_search_steps(results, ["naive", "Boyer-Moore"])
    heights = [bar.get_height() for bar in ax.patches]
    assert heights[0] > heights[1] > 0
    empty = plot_search_steps([detection.naive_search(b"a", b"")], ["empty"])
    assert empty.patches[0].get_height() == 0.0
    with pytest.raises(ValueError, match="names"):
        plot_search_steps(results, ["naive"])


def test_meta_alerts_one_row_per_incident():
    stream = [
        detection.Alert(float(t), "198.51.100.7", "203.0.113.10", 22, "scan", s)
        for t, s in enumerate(["snort", "bro", "snort"])
    ]
    ax = plot_meta_alerts(detection.correlate_alerts(stream))
    assert len(ax.lines) == 1
    assert [t.get_text() for t in ax.get_legend().get_texts()] == ["bro", "snort"]
    empty = plot_meta_alerts(detection.correlate_alerts([]))
    assert empty.get_legend() is None
