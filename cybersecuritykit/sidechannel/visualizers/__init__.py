"""Plotting functions for :mod:`cybersecuritykit.sidechannel`.

Imports matplotlib, so ``import cybersecuritykit`` does not load this module;
import it explicitly: ``from cybersecuritykit.sidechannel.visualizers import ...``.
"""

from cybersecuritykit.sidechannel.visualizers.plots import (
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

__all__ = [
    "plot_bit_margins",
    "plot_dfa_candidates",
    "plot_emanation",
    "plot_key_rank",
    "plot_key_scores",
    "plot_keystroke_ranking",
    "plot_probing_grid",
    "plot_trace",
    "plot_tvla",
]
