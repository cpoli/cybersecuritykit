"""Matplotlib figures for :mod:`cybersecuritykit.privacy`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from cybersecuritykit.privacy.visualizers.plots import (
    plot_class_sizes,
    plot_equivalence_classes,
    plot_exponential_choice,
    plot_homer_statistics,
    plot_laplace_releases,
    plot_membership_scores,
    plot_privacy_loss,
    plot_randomized_response,
    plot_rappor_estimates,
    plot_rdp_curve,
    plot_reconstruction,
    plot_sparse_scores,
    plot_training_loss,
)

__all__: list[str] = [
    "plot_class_sizes",
    "plot_equivalence_classes",
    "plot_exponential_choice",
    "plot_homer_statistics",
    "plot_laplace_releases",
    "plot_membership_scores",
    "plot_privacy_loss",
    "plot_randomized_response",
    "plot_rappor_estimates",
    "plot_rdp_curve",
    "plot_reconstruction",
    "plot_sparse_scores",
    "plot_training_loss",
]
