"""Smoke tests for cybersecuritykit.network.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt
import pytest

import cybersecuritykit as csk
from cybersecuritykit.network.visualizers import (
    plot_amplification_factors,
    plot_as_graph,
    plot_marks,
    plot_observer_views,
    plot_scan_order,
    plot_scan_result,
    plot_traffic,
)

network = csk.network


def teardown_function():
    plt.close("all")


def test_traffic_stacks_one_bar_series_per_label():
    traffic = network.merge_traffic(
        network.benign_traffic(4.0, 5.0, seed=1),
        network.syn_flood_traffic("203.0.113.10", duration=4.0, rate=20.0, seed=1),
    )
    ax = plot_traffic(traffic)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert len(ax.containers) == len(traffic.labels) == 2
    assert sum(p.get_height() for p in ax.patches) == len(traffic)
    with pytest.raises(ValueError, match="bin_width"):
        plot_traffic(traffic, bin_width=0.0)


def test_scan_result_draws_one_bar_per_port_and_titles_the_kind():
    host = network.HostStack("203.0.113.20", open_ports=(22, 80), filtered_ports=(25,))
    _, given = plt.subplots()
    ax = plot_scan_result(network.port_scan(host, [21, 22, 25, 80], kind="syn"), ax=given)
    assert ax is given
    assert ax.get_title().startswith("syn scan: 4 probes")
    assert len(ax.get_legend().get_texts()) == 3


def test_scan_order_plots_every_address():
    order = network.cyclic_scan_order("192.0.2.0/28", seed=2)
    ax = plot_scan_order(order)
    assert len(ax.lines[0].get_xdata()) == 16
    assert ax.get_title() == f"g = {order.generator} mod p = 17"


def test_marks_draw_observed_bars_and_the_expected_curve():
    result = network.packet_marking(path_length=5, p=0.2, seed=1)
    ax = plot_marks(result)
    assert len(ax.patches) == len(result.marks)
    assert len(ax.lines[0].get_ydata()) == len(result.marks)


def test_as_graph_with_and_without_a_hijack():
    graph = network.random_as_graph(8, extra_links=3, seed=1)
    plain = plot_as_graph(graph)
    assert len(plain.lines) == len(graph.links)
    assert plain.get_title() == ""
    hijack = network.bgp_hijack(graph, victim=graph.asns[0], attacker=graph.asns[4])
    ax = plot_as_graph(graph, hijack)
    assert ax.get_title().endswith(f"{len(hijack.hijacked)} of 6 ASes hijacked")


def test_amplification_factors_on_a_log_axis():
    ax = plot_amplification_factors()
    assert ax.get_xscale() == "log"
    assert len(ax.patches) == len(network.AMPLIFICATION_FACTORS)


def test_observer_views_draw_one_bar_per_view():
    names = [network.host_name(x) for x in ("a", "b", "c", "d")]
    views = [network.doh_observer(names, transport="udp53"), network.doh_observer(names, ech=True)]
    ax = plot_observer_views(views, ["DNS", "DoH+ECH"])
    assert [p.get_height() for p in ax.patches] == [1.0, 1.0]
    with pytest.raises(ValueError, match="same length"):
        plot_observer_views(views, ["one"])
