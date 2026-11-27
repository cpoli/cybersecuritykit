"""Plotting functions for :mod:`cybersecuritykit.risk`.

Imports matplotlib, so ``import cybersecuritykit`` does not load this module;
import it explicitly: ``from cybersecuritykit.risk.visualizers import ...``.
"""

from cybersecuritykit.risk.visualizers.plots import (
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

__all__ = [
    "plot_attack_scenarios",
    "plot_breach_sizes",
    "plot_claims_distribution",
    "plot_coverage_efficiency",
    "plot_gordon_loeb",
    "plot_kill_chain",
    "plot_loss_exceedance",
    "plot_stackelberg_coverage",
    "plot_vulnerability_window",
]
