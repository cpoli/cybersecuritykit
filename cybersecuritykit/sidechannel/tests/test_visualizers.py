"""Smoke tests for cybersecuritykit.sidechannel.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import (
    plot_bit_margins,
    plot_dfa_candidates,
    plot_emanation,
    plot_key_rank,
    plot_key_scores,
    plot_keystroke_ranking,
    plot_probing_grid,
    plot_trace,
    plot_tvla,
)

sc = csk.sidechannel
KEY = bytes(range(16))


def teardown_function():
    plt.close("all")


def test_bit_margins_colour_by_sign():
    result = sc.FactorRecoveryResult(factor=1, success=False, queries=0, margins=(1.0, -2.0))
    ax = plot_bit_margins(result, title="bits")
    assert isinstance(ax, matplotlib.axes.Axes) and len(ax.patches) == 2
    assert ax.get_title() == "bits"
    assert plot_bit_margins(result).get_title() == ""


def test_trace_and_scores():
    traces = sc.aes_power_traces(KEY, 50, seed=0)
    ax = plot_trace(traces.traces[0], title="trace")
    assert len(ax.lines) == 1 and ax.get_title() == "trace"
    assert plot_trace((1.0, 2.0)).get_title() == ""
    guess = sc.cpa_attack(traces, 0)
    ax = plot_key_scores(guess, correct=0, title="CPA")
    assert len(ax.patches) == 256 and ax.get_title() == "CPA"
    assert plot_key_scores(guess).get_title() == ""


def test_key_rank_and_tvla_legends():
    _, ax = plt.subplots()
    assert plot_key_rank([10, 100], [5, 0], ax, label="CPA") is ax
    assert ax.get_legend() is not None and ax.get_xscale() == "log"
    assert plot_key_rank([10], [0]).get_legend() is None
    result = sc.TVLAResult(t=(0.0, 5.0), threshold=4.5)
    ax = plot_tvla(result, label="device")
    assert len(ax.lines) == 3 and ax.get_legend() is not None
    assert plot_tvla(result).get_legend() is None


def test_images_and_bars():
    em = sc.EmanationResult(line_period=2, image=((0.0, 1.0),), autocorrelation=(1.0,))
    ax = plot_emanation(em, title="screen")
    assert len(ax.images) == 1 and ax.get_title() == "screen"
    assert plot_emanation(em).get_title() == ""
    dfa = sc.DFAResult(key=None, candidates=((1,), (1, 2)), faults=2)
    ax = plot_dfa_candidates(dfa, title="DFA")
    assert len(ax.patches) == 2 and ax.get_title() == "DFA"
    assert plot_dfa_candidates(dfa).get_title() == ""


def test_keystroke_ranking_and_probing_grid():
    result = sc.KeystrokeResult(candidates=("ab", "cd"), log_likelihoods=(-1.0, -2.0))
    ax = plot_keystroke_ranking(result, top=1, highlight="ab")
    assert len(ax.patches) == 1
    grid = [sc.probing_check("isw", 2, 1), sc.probing_check("isw", 2, 2)]
    ax = plot_probing_grid(grid)
    assert len(ax.collections) == 2
