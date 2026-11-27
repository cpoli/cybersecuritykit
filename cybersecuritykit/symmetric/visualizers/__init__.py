"""Matplotlib figures for :mod:`cybersecuritykit.symmetric`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from cybersecuritykit.symmetric.visualizers.plots import (
    plot_avalanche,
    plot_block_pattern,
    plot_collisions,
    plot_distinguisher_advantage,
    plot_key_scores,
    plot_linear_complexity,
    plot_sbox_table,
)

__all__: list[str] = [
    "plot_avalanche",
    "plot_block_pattern",
    "plot_collisions",
    "plot_distinguisher_advantage",
    "plot_key_scores",
    "plot_linear_complexity",
    "plot_sbox_table",
]
