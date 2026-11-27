"""Plotting functions for :mod:`cybersecuritykit.software`.

Imports matplotlib, so ``import cybersecuritykit`` does not load this module;
import it explicitly: ``from cybersecuritykit.software.visualizers import ...``.
"""

from cybersecuritykit.software.visualizers.plots import (
    plot_aslr_attempts,
    plot_coverage,
    plot_leak,
    plot_memory_map,
    plot_smash_success,
)

__all__ = [
    "plot_aslr_attempts",
    "plot_coverage",
    "plot_leak",
    "plot_memory_map",
    "plot_smash_success",
]
