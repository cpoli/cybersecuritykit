"""Matplotlib figures for :mod:`cybersecuritykit.access`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from cybersecuritykit.access.visualizers.plots import (
    plot_access_matrix,
    plot_decisions,
    plot_rbac_scaling,
    plot_safety_growth,
    plot_security_lattice,
    plot_take_grant,
)

__all__: list[str] = [
    "plot_access_matrix",
    "plot_decisions",
    "plot_rbac_scaling",
    "plot_safety_growth",
    "plot_security_lattice",
    "plot_take_grant",
]
