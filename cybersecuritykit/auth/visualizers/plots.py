"""Plotting functions for :mod:`cybersecuritykit.auth`."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.auth.core.base import (
    BiometricScores,
    CrackResult,
    DriftResult,
    EqualErrorRate,
    ErrorRates,
    GuessingMetrics,
    HoneywordAttack,
    PhishingOutcome,
    RainbowLookup,
    RainbowTable,
    SlowHash,
    TradeoffCost,
    ZipfFit,
)
from cybersecuritykit.auth.systems.metrics import guesswork_bits, min_entropy, shannon_entropy
from cybersecuritykit.auth.systems.otp import hotp_guess_probability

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

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"
_SERIES = (_OBSERVED, _HIGHLIGHT, "#16a34a", "#9333ea", "#ea580c")


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_attack_cost(results: Mapping[str, CrackResult], ax: Axes | None = None) -> Axes:
    """Hashes an offline attack computed, one bar per labelled attack.

    Each bar is annotated with the fraction of accounts it cracked, so a salt
    or a fresh challenge shows up as more work for the same result.

    Parameters
    ----------
    results : mapping of str to CrackResult
        Attacks to compare, by label.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    labels = list(results)
    bars = ax.bar(labels, [results[k].hashes for k in labels], color=_OBSERVED)
    for bar, label in zip(bars, labels, strict=True):
        ax.annotate(f"{results[label].fraction:.0%} cracked",
                    (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", textcoords="offset points", xytext=(0, 3))  # fmt: skip
    ax.set_ylabel("hashes computed")
    return ax


def plot_crack_curve(results: Mapping[str, CrackResult], ax: Axes | None = None) -> Axes:
    """Fraction of accounts cracked against the number of guesses, per attack.

    Parameters
    ----------
    results : mapping of str to CrackResult
        Attacks to compare, by label.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for colour, (label, result) in zip(_SERIES, results.items(), strict=False):
        numbers = sorted(result.guess_numbers.values())
        xs = [1, *numbers, max(result.guesses, 1)]
        ys = [0.0, *(i / result.total for i in range(1, len(numbers) + 1)), result.fraction]
        ax.step(xs, ys, where="post", color=colour, label=label)
    ax.set_xscale("log")
    ax.set_xlabel("guesses")
    ax.set_ylabel("fraction of accounts cracked")
    ax.legend()
    return ax


def plot_slow_hash_work(hashes: Sequence[SlowHash], ax: Axes | None = None) -> Axes:
    """Work of an adaptive hash against its cost parameter, on a log scale.

    Parameters
    ----------
    hashes : sequence of SlowHash
        Results at several costs.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot([h.cost for h in hashes], [h.work for h in hashes], "o-", color=_OBSERVED,
            label="key-schedule expansions")  # fmt: skip
    costs = [h.cost for h in hashes]
    ax.plot(costs, [2.0**c for c in costs], "--", color=_REFERENCE, label="$2^{cost}$")
    ax.set_yscale("log", base=2)
    ax.set_xlabel("cost")
    ax.set_ylabel("work per password guess")
    ax.legend()
    return ax


def plot_memory_tradeoff(costs: Sequence[TradeoffCost], ax: Axes | None = None) -> Axes:
    """Recomputation penalty against the fraction of memory an attacker keeps.

    Parameters
    ----------
    costs : sequence of TradeoffCost
        Attacks storing different fractions of the blocks.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot([c.memory_fraction for c in costs], [c.penalty for c in costs], "o-",
            color=_OBSERVED, label="observed penalty")  # fmt: skip
    ax.axhline(1.0, color=_REFERENCE, linestyle="--", label="full memory")
    ax.set_xscale("log", base=2)
    ax.set_yscale("log", base=2)
    ax.set_xlabel("fraction of blocks stored")
    ax.set_ylabel("hashes relative to the honest computation")
    ax.legend()
    return ax


def plot_lookup_cost(
    runs: Sequence[tuple[RainbowTable, Sequence[RainbowLookup]]], ax: Axes | None = None
) -> Axes:
    """Mean lookup hashes against table size, one point per chain length.

    Parameters
    ----------
    runs : sequence of tuple
        Pairs of a :class:`~cybersecuritykit.auth.core.base.RainbowTable` and the
        sequence of :class:`~cybersecuritykit.auth.core.base.RainbowLookup` made against it.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    sizes = [len(table.endpoints) for table, _ in runs]
    means = [sum(x.hashes for x in lookups) / len(lookups) for _, lookups in runs]
    ax.plot(sizes, means, "o-", color=_OBSERVED)
    for (table, _), size, mean in zip(runs, sizes, means, strict=True):
        ax.annotate(f"t = {table.chain_length}", (size, mean),
                    textcoords="offset points", xytext=(6, 4))  # fmt: skip
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("chains stored")
    ax.set_ylabel("mean hashes per lookup")
    return ax


def plot_guessing_metrics(metrics: Mapping[str, GuessingMetrics], ax: Axes | None = None) -> Axes:
    """Grouped bars of the guessing metrics, one group per labelled corpus.

    Parameters
    ----------
    metrics : mapping of str to GuessingMetrics
        Metrics by corpus label, such as one per composition policy.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    labels = list(metrics)
    fields = ("shannon", "min_entropy", "success_rate", "guesswork")
    width = 0.8 / len(fields)
    for j, (field, colour) in enumerate(zip(fields, _SERIES, strict=False)):
        xs = [i + (j - 1.5) * width for i in range(len(labels))]
        ax.bar(xs, [getattr(metrics[k], field) for k in labels], width, color=colour,
               label=field.replace("_", " "))  # fmt: skip
    ax.set_xticks(range(len(labels)), labels)
    ax.set_ylabel("bits")
    ax.legend()
    return ax


def plot_guesswork_curve(
    counts: Sequence[int], alphas: Sequence[float] | None = None, ax: Axes | None = None
) -> Axes:
    """Bonneau's :math:`\\tilde G_\\alpha` against the success rate :math:`\\alpha`.

    Parameters
    ----------
    counts : sequence of int
        Frequency of each distinct password.
    alphas : sequence of float, optional
        Success rates to evaluate; 40 points in ``(0, 1]`` by default.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    alphas = [i / 40 for i in range(1, 41)] if alphas is None else list(alphas)
    ax.plot(alphas, [guesswork_bits(counts, a) for a in alphas], color=_OBSERVED,
            label=r"$\tilde G_\alpha$")  # fmt: skip
    ax.axhline(shannon_entropy(counts), color=_HIGHLIGHT, linestyle="--", label="Shannon")
    ax.axhline(min_entropy(counts), color=_REFERENCE, linestyle=":", label="min-entropy")
    ax.set_xlabel(r"success rate $\alpha$")
    ax.set_ylabel("bits")
    ax.legend()
    return ax


def plot_rank_frequency(counts: Sequence[int], fit: ZipfFit, ax: Axes | None = None) -> Axes:
    """Log-log rank-frequency plot with the fitted Zipf line.

    Parameters
    ----------
    counts : sequence of int
        Frequency of each distinct password.
    fit : ZipfFit
        A fit of the same counts.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ordered = sorted(counts, reverse=True)
    ranks = range(1, len(ordered) + 1)
    ax.loglog(ranks, ordered, ".", color=_OBSERVED, label="observed")
    fitted = range(1, fit.ranks + 1)
    ax.loglog(fitted, [fit.constant / r**fit.exponent for r in fitted], color=_HIGHLIGHT,
              label=f"$C / r^{{{fit.exponent:.2f}}}$")  # fmt: skip
    ax.set_xlabel("rank")
    ax.set_ylabel("frequency")
    ax.legend()
    return ax


def plot_lamport_work(n: int, ax: Axes | None = None) -> Axes:
    """Hashes each side computes at each login of an ``n``-step Lamport chain.

    Parameters
    ----------
    n : int
        Chain length, at least 1.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    logins = range(1, n + 1)
    ax.plot(logins, [n - i for i in logins], color=_OBSERVED,
            label="client, from the secret")  # fmt: skip
    ax.plot(logins, [1] * n, color=_HIGHLIGHT, label="server")
    ax.set_xlabel("login")
    ax.set_ylabel("hashes")
    ax.legend()
    return ax


def plot_guess_probability(
    attempts: Sequence[int], look_aheads: Sequence[int] = (0, 10, 100), ax: Axes | None = None
) -> Axes:
    """Probability that blind HOTP guessing succeeds within some attempts.

    Parameters
    ----------
    attempts : sequence of int
        Numbers of attempts, each at least 1.
    look_aheads : sequence of int, optional
        Server look-ahead windows to compare.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for colour, s in zip(_SERIES, look_aheads, strict=False):
        ys = [hotp_guess_probability(a, look_ahead=s) for a in attempts]
        ax.plot(attempts, ys, color=colour, label=f"look-ahead {s}")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("guessing attempts")
    ax.set_ylabel("probability of a successful guess")
    ax.legend()
    return ax


def plot_totp_drift(
    results: Mapping[str, DriftResult], window: int = 1, ax: Axes | None = None
) -> Axes:
    """Token clock skew in steps per day, with rejected logins marked.

    Parameters
    ----------
    results : mapping of str to DriftResult
        Simulations by label, such as with and without resynchronization.
    window : int, optional
        The verifier's window, drawn as a band.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.axhspan(-window - 0.5, window + 0.5, color=_REFERENCE, alpha=0.3, label="window")
    for colour, (label, result) in zip(_SERIES, results.items(), strict=False):
        ax.plot(result.days, result.skew, color=colour, label=label)
        rejected = [d for d, ok in zip(result.days, result.accepted, strict=True) if not ok]
        ax.plot(rejected, [result.skew[d] for d in rejected], "x", color=colour)
    ax.set_xlabel("day")
    ax.set_ylabel("skew (time steps)")
    ax.legend()
    return ax


def plot_honeyword_detection(attacks: Sequence[HoneywordAttack], ax: Axes | None = None) -> Axes:
    """Observed alarm rate against the number of sweetwords, beside :math:`1 - 1/k`.

    Parameters
    ----------
    attacks : sequence of HoneywordAttack
        Attacks with different ``k``.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ks = [a.k for a in attacks]
    ax.plot(ks, [a.detection_rate for a in attacks], "o", color=_OBSERVED, label="observed")
    ax.plot(ks, [1 - 1 / k for k in ks], "--", color=_REFERENCE, label="$1 - 1/k$")
    ax.set_xlabel("sweetwords per account k")
    ax.set_ylabel("fraction of logins raising an alarm")
    ax.legend()
    return ax


def plot_score_distributions(
    scores: BiometricScores, threshold: float | None = None, ax: Axes | None = None
) -> Axes:
    """Histograms of genuine and impostor Hamming distances.

    Parameters
    ----------
    scores : BiometricScores
        Simulated comparisons.
    threshold : float, optional
        A decision threshold to mark.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    bins = [i / 100 for i in range(101)]
    ax.hist(scores.genuine, bins=bins, density=True, color=_OBSERVED, alpha=0.7, label="genuine")
    ax.hist(scores.impostor, bins=bins, density=True, color=_REFERENCE, alpha=0.7,
            label="impostor")  # fmt: skip
    if threshold is not None:
        ax.axvline(threshold, color=_HIGHLIGHT, linestyle="--", label="threshold")
    ax.set_xlabel("fractional Hamming distance")
    ax.set_ylabel("density")
    ax.legend()
    return ax


def plot_far_frr(
    rates: ErrorRates, eer: EqualErrorRate | None = None, ax: Axes | None = None
) -> Axes:
    """False accept and false reject rates against the threshold.

    Parameters
    ----------
    rates : ErrorRates
        Rates at several thresholds.
    eer : EqualErrorRate, optional
        The equal error point to mark.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(rates.thresholds, rates.far, color=_HIGHLIGHT, label="false accept rate")
    ax.plot(rates.thresholds, rates.frr, color=_OBSERVED, label="false reject rate")
    if eer is not None:
        ax.plot([eer.threshold], [(eer.far + eer.frr) / 2], "o", color="black",
                label="equal error rate")  # fmt: skip
    ax.set_xlabel("threshold")
    ax.set_ylabel("error rate")
    ax.legend()
    return ax


def plot_phishing(outcome: PhishingOutcome, ax: Axes | None = None) -> Axes:
    """Phishing victims and account takeovers under TOTP and under WebAuthn.

    Parameters
    ----------
    outcome : PhishingOutcome
        A simulated campaign.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    labels = ["fooled", "TOTP takeovers", "WebAuthn takeovers"]
    values = [outcome.fooled, outcome.totp_takeovers, outcome.webauthn_takeovers]
    ax.bar(labels, values, color=[_REFERENCE, _HIGHLIGHT, _OBSERVED])
    ax.set_ylim(0, max(1, math.ceil(outcome.fooled * 1.1)))
    ax.set_ylabel(f"accounts (of {outcome.users})")
    return ax
