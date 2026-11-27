"""Smoke tests for cybersecuritykit.software.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import (
    plot_aslr_attempts,
    plot_coverage,
    plot_leak,
    plot_memory_map,
    plot_smash_success,
)

software = csk.software


def teardown_function():
    plt.close("all")


def test_memory_map_draws_one_bar_per_region_labelled_with_permissions():
    regions = software.memory_map(software.fingerd_target(), software.Mitigations(wx=True))
    ax = plot_memory_map(regions)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert len(ax.patches) == len(regions)
    assert {t.get_text() for t in ax.texts} == {r.permissions for r in regions}


def test_smash_success_plots_measured_and_expected_rates_on_given_axes():
    results = [software.stack_smash(sled, jitter=16, trials=20) for sled in (0, 8, 16)]
    _, given = plt.subplots()
    ax = plot_smash_success(results, ax=given)
    assert ax is given
    assert list(ax.lines[0].get_xdata()) == [0, 8, 16]
    assert list(ax.lines[1].get_ydata()) == [r.expected_rate for r in results]


def test_aslr_attempts_draw_a_bar_per_run_and_the_expectation():
    results = [software.aslr_brute_force(b) for b in (1, 2, 3)]
    ax = plot_aslr_attempts(results)
    assert [p.get_height() for p in ax.patches] == [r.attempts for r in results]
    assert list(ax.lines[0].get_ydata()) == [software.expected_attempts(b) for b in (1, 2, 3)]


def test_coverage_plots_one_line_per_campaign():
    target = software.magic_target(b"CS")
    runs = {
        "random": software.random_fuzz(target, 50),
        "coverage": software.coverage_fuzz(target, 50),
    }
    ax = plot_coverage(runs)
    assert [line.get_label() for line in ax.lines] == ["random", "coverage"]


def test_leak_marks_leaked_bytes():
    result = software.heartbleed(b"hat", 40)
    ax = plot_leak(result)
    assert len(ax.patches) == len(result.response)
    assert ax.get_title() == f"{len(result.leaked)} bytes leaked"
