"""Plotting functions for :mod:`cybersecuritykit.detection`.

Imports matplotlib, so ``import cybersecuritykit`` does not load this module;
import it explicitly: ``from cybersecuritykit.detection.visualizers import ...``.
"""

from cybersecuritykit.detection.visualizers.plots import (
    plot_base_rate,
    plot_cusum,
    plot_meta_alerts,
    plot_roc,
    plot_scores,
    plot_search_steps,
    plot_trw,
)

__all__ = [
    "plot_base_rate",
    "plot_cusum",
    "plot_meta_alerts",
    "plot_roc",
    "plot_scores",
    "plot_search_steps",
    "plot_trw",
]
