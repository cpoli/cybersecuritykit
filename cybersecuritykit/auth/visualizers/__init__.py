"""Matplotlib figures for :mod:`cybersecuritykit.auth`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from cybersecuritykit.auth.visualizers.plots import (
    plot_attack_cost,
    plot_crack_curve,
    plot_far_frr,
    plot_guess_probability,
    plot_guessing_metrics,
    plot_guesswork_curve,
    plot_honeyword_detection,
    plot_lamport_work,
    plot_lookup_cost,
    plot_memory_tradeoff,
    plot_phishing,
    plot_rank_frequency,
    plot_score_distributions,
    plot_slow_hash_work,
    plot_totp_drift,
)

__all__: list[str] = [
    "plot_attack_cost",
    "plot_crack_curve",
    "plot_far_frr",
    "plot_guess_probability",
    "plot_guessing_metrics",
    "plot_guesswork_curve",
    "plot_honeyword_detection",
    "plot_lamport_work",
    "plot_lookup_cost",
    "plot_memory_tradeoff",
    "plot_phishing",
    "plot_rank_frequency",
    "plot_score_distributions",
    "plot_slow_hash_work",
    "plot_totp_drift",
]
