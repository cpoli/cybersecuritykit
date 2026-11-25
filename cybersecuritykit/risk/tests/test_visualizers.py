"""Smoke tests for cybersecuritykit.risk.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk.visualizers import (
    plot_attack_scenarios,
    plot_breach_sizes,
    plot_claims_distribution,
    plot_coverage_efficiency,
    plot_gordon_loeb,
    plot_kill_chain,
    plot_loss_exceedance,
    plot_stackelberg_coverage,
    plot_vulnerability_window,
)

rk = csk.risk


def teardown_function():
    plt.close("all")


def test_attack_scenarios_skip_impossible_ones_and_draw_on_given_axes():
    a, b, c = rk.BasicEvent("a"), rk.BasicEvent("b"), rk.BasicEvent("c")
    tree = rk.Gate("or", (a, rk.Gate("and", (b, c))))
    result = rk.cheapest_attack(tree, {"a": 5.0, "b": 1.0, "c": 1.0}, impossible={"a"})
    _, given = plt.subplots()
    ax = plot_attack_scenarios(result, ax=given)
    assert ax is given
    assert len(ax.patches) == 1
    assert ax.get_title() == "cheapest attack: 2"


def test_vulnerability_window_marks_the_peak():
    window = rk.vulnerability_window(100, 5, 10, 20, 40, seed=1)
    ax = plot_vulnerability_window(window)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert len(ax.patches) == 40
    assert ax.lines[-1].get_xdata()[0] == window.peak_day


def test_gordon_loeb_curve_marks_optimum_and_bound():
    ax = plot_gordon_loeb(0.5, 1_000, 0.01)
    best = rk.gordon_loeb(0.5, 1_000, 0.01)
    assert [line.get_xdata()[0] for line in ax.lines[1:]] == [best.investment, best.bound]
    assert len(ax.lines[0].get_xdata()) == 201


def test_claims_distribution_title_states_whether_the_market_exists():
    good = plot_claims_distribution(rk.cyber_insurance(200, 0.05, 0.0, 1.0, 2.0))
    assert len(good.patches) == 201 and good.get_title() == "market exists"
    bad = plot_claims_distribution(rk.cyber_insurance(20, 0.05, 0.9, 1.0, 0.1))
    assert bad.get_title() == "market fails"


def test_loss_exceedance_is_a_step_curve_with_three_percentiles():
    result = rk.fair_simulation((1, 2, 4), (0.1, 0.3, 0.5), (10, 50, 200), years=50)
    ax = plot_loss_exceedance(result)
    assert len(ax.lines) == 4
    assert ax.lines[0].get_ydata()[-1] == 0


def test_stackelberg_coverage_highlights_the_attacked_target():
    gates = [rk.TargetPayoffs("a", 1, -5, -1, 5), rk.TargetPayoffs("b", 2, -2, -1, 2)]
    ax = plot_stackelberg_coverage(rk.stackelberg_security(gates, 1))
    assert len(ax.patches) == 2 and ax.get_title() == "attacked: b"


def test_kill_chain_has_a_bar_per_phase():
    ax = plot_kill_chain(rk.kill_chain({"delivery": 0.5}, attempts=20, seed=1))
    assert len(ax.patches) == len(rk.KILL_CHAIN_PHASES)


def test_breach_sizes_draw_data_and_both_fits():
    sizes = rk.synthetic_breach_sizes(200, seed=1)
    ax = plot_breach_sizes(sizes, rk.breach_size_fit(sizes, xmin=1_000.0))
    assert len(ax.lines) == 3
    assert ax.get_xscale() == ax.get_yscale() == "log"


def test_coverage_efficiency_places_both_strategies_in_the_unit_square():
    result = rk.epss(rk.synthetic_vulnerabilities(200, seed=1), iterations=50)
    ax = plot_coverage_efficiency(result)
    assert len(ax.collections) == 2
    assert ax.get_xlim() == (0, 1)
