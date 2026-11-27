"""Plotting functions for :mod:`cybersecuritykit.privacy`."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.privacy.core.base import (
    DPSGDResult,
    EquivalenceClass,
    ExponentialChoice,
    LaplaceRelease,
    MembershipAttack,
    PrivacyLoss,
    RandomizedResponseResult,
    RapporEstimate,
    RDPAccount,
    ReconstructionResult,
    SparseMatch,
    Uniqueness,
)
from cybersecuritykit.privacy.systems.mechanisms import laplace_density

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

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_randomized_response(
    results: Sequence[RandomizedResponseResult], ax: Axes | None = None
) -> Axes:
    """Warner estimates with two-standard-error bars against the design probability.

    Parameters
    ----------
    results : sequence of RandomizedResponseResult
        Surveys of the same population at different ``p``.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ps = [r.p for r in results]
    ax.errorbar(
        ps,
        [r.estimate for r in results],
        yerr=[2 * r.standard_error for r in results],
        fmt="o",
        color=_OBSERVED,
        capsize=3,
        label="estimate $\\pm$ 2 SE",
    )
    ax.axhline(results[0].true_fraction, color=_HIGHLIGHT, linestyle="--", label="true fraction")
    ax.set_xlabel("probability $p$ of answering the sensitive question")
    ax.set_ylabel("estimated fraction")
    ax.legend()
    return ax


def plot_class_sizes(uniqueness: Uniqueness, ax: Axes | None = None) -> Axes:
    """Bar chart of how many people share each quasi-identifier combination.

    Parameters
    ----------
    uniqueness : Uniqueness
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
        Bar ``s`` counts the people in classes of size ``s``; size 1 is red.
    """
    ax = _axes(ax)
    people = Counter[int]()
    for size in uniqueness.class_sizes:
        people[size] += size
    sizes = sorted(people)
    colors = [_HIGHLIGHT if s == 1 else _OBSERVED for s in sizes]
    ax.bar([str(s) for s in sizes], [people[s] for s in sizes], color=colors)
    ax.set_xlabel("people sharing the same " + ", ".join(uniqueness.quasi))
    ax.set_ylabel("people")
    ax.set_title(f"{uniqueness.fraction:.0%} unique")
    return ax


def plot_equivalence_classes(classes: Sequence[EquivalenceClass], ax: Axes | None = None) -> Axes:
    """Stacked bars of the sensitive values inside each equivalence class.

    Parameters
    ----------
    classes : sequence of EquivalenceClass
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
        One bar per class, one segment per distinct sensitive value; a class
        holding a single value (homogeneous) is outlined in red.
    """
    ax = _axes(ax)
    labels = [f"{c.zip_code}\n{c.age}\n{c.sex}" for c in classes]
    for i, c in enumerate(classes):
        bottom = 0
        counts = Counter(c.conditions)
        homogeneous = len(counts) == 1
        for value in sorted(counts):
            ax.bar(
                i,
                counts[value],
                bottom=bottom,
                color=_HIGHLIGHT if homogeneous else _OBSERVED,
                edgecolor="white",
            )
            bottom += counts[value]
    ax.set_xticks(range(len(classes)), labels, fontsize="small")
    ax.set_ylabel("records")
    return ax


def plot_reconstruction(results: Sequence[ReconstructionResult], ax: Axes | None = None) -> Axes:
    """Reconstruction errors against the noise added to every answer.

    Parameters
    ----------
    results : sequence of ReconstructionResult
        Attacks on the same database at different noise levels.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    noise = [r.noise for r in results]
    ax.plot(noise, [r.errors for r in results], "o-", color=_OBSERVED, label="errors")
    ax.plot(noise, [r.bound for r in results], "--", color=_REFERENCE, label="4E bound")
    ax.axhline(len(results[0].truth), color=_HIGHLIGHT, linestyle=":", label="database size")
    ax.set_xlabel("noise bound $E$ on every answer")
    ax.set_ylabel("wrong bits")
    ax.legend()
    return ax


def plot_laplace_releases(release: LaplaceRelease, ax: Axes | None = None) -> Axes:
    """Histogram of Laplace-mechanism releases beside the Laplace density.

    Parameters
    ----------
    release : LaplaceRelease
        Many releases of one value.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.hist(release.releases, bins=40, density=True, color=_OBSERVED, label="releases")
    lo, hi = min(release.releases), max(release.releases)
    xs = [lo + (hi - lo) * i / 200 for i in range(201)]
    ys = [laplace_density(x, release.value, release.scale) for x in xs]
    ax.plot(xs, ys, color=_HIGHLIGHT, label=f"Laplace, $b = {release.scale:g}$")
    ax.axvline(release.value, color=_REFERENCE, linestyle="--", label="true value")
    ax.set_xlabel("released value")
    ax.set_ylabel("density")
    ax.legend()
    return ax


def plot_exponential_choice(choice: ExponentialChoice, ax: Axes | None = None) -> Axes:
    """Exponential-mechanism probabilities beside the observed choice frequencies.

    Parameters
    ----------
    choice : ExponentialChoice
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    counts = Counter(choice.choices)
    xs = range(len(choice.candidates))
    ax.bar([x - 0.2 for x in xs], choice.probabilities, 0.4, color=_OBSERVED, label="probability")
    observed = [counts[c] / len(choice.choices) for c in choice.candidates]
    ax.bar([x + 0.2 for x in xs], observed, 0.4, color=_REFERENCE, label="observed")
    ax.set_xticks(list(xs), choice.candidates)
    ax.set_ylabel("chance of being chosen")
    ax.legend()
    return ax


def plot_privacy_loss(
    loss: PrivacyLoss, bounds: Mapping[str, float] | None = None, ax: Axes | None = None
) -> Axes:
    """Histogram of the privacy-loss random variable with composition bounds.

    Parameters
    ----------
    loss : PrivacyLoss
    bounds : mapping of str to float, optional
        Named bounds (such as basic and advanced composition) drawn as lines.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.hist(loss.losses, bins=40, color=_OBSERVED, label=f"loss of {loss.k} releases")
    ax.axvline(loss.mean, color=_REFERENCE, linestyle="--", label="mean")
    for i, (name, value) in enumerate((bounds or {}).items()):
        ax.axvline(value, color=_HIGHLIGHT, linestyle=("-", ":", "-.")[i % 3], label=name)
    ax.set_xlabel("privacy loss")
    ax.set_ylabel("runs")
    ax.legend()
    return ax


def plot_rdp_curve(account: RDPAccount, ax: Axes | None = None) -> Axes:
    r"""The :math:`(\varepsilon, \delta)` guarantee obtained from each Rényi order.

    Parameters
    ----------
    account : RDPAccount
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
        The best order is marked in red.
    """
    ax = _axes(ax)
    ax.plot(account.alphas, account.epsilons, "o-", color=_OBSERVED, markersize=3)
    ax.plot([account.alpha], [account.epsilon], "o", color=_HIGHLIGHT, markersize=8)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Rényi order $\\alpha$")
    ax.set_ylabel(f"$\\varepsilon$ at $\\delta = {account.delta:g}$")
    ax.set_title(f"best $\\varepsilon = {account.epsilon:.2f}$ at $\\alpha = {account.alpha:g}$")
    return ax


def plot_training_loss(results: Mapping[str, DPSGDResult], ax: Axes | None = None) -> Axes:
    """Training-loss curves of several (private and non-private) SGD runs.

    Parameters
    ----------
    results : mapping of str to DPSGDResult
        Label of each run.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    colors = (_REFERENCE, _OBSERVED, _HIGHLIGHT)
    for i, (name, result) in enumerate(results.items()):
        ax.plot(result.losses, color=colors[i % 3], label=name)
    ax.set_xlabel("step")
    ax.set_ylabel("log loss")
    ax.legend()
    return ax


def plot_rappor_estimates(
    estimate: RapporEstimate, truth: Mapping[str, int] | None = None, ax: Axes | None = None
) -> Axes:
    """Decoded RAPPOR counts per candidate, beside the true counts when given.

    Parameters
    ----------
    estimate : RapporEstimate
    truth : mapping of str to int, optional
        True number of clients per candidate.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    xs = range(len(estimate.candidates))
    ax.bar([x - 0.2 for x in xs], estimate.estimates, 0.4, color=_OBSERVED, label="estimate")
    if truth is not None:
        true = [truth.get(c, 0) for c in estimate.candidates]
        ax.bar([x + 0.2 for x in xs], true, 0.4, color=_REFERENCE, label="truth")
    ax.set_xticks(list(xs), estimate.candidates, rotation=30)
    ax.set_ylabel("clients")
    ax.legend()
    return ax


def plot_sparse_scores(match: SparseMatch, ax: Axes | None = None) -> Axes:
    """The Narayanan-Shmatikov scoreboard, sorted, with the best record in red.

    Parameters
    ----------
    match : SparseMatch
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ranked = sorted(match.scores, reverse=True)
    colors = [_HIGHLIGHT if match.match is not None else _OBSERVED] + [_OBSERVED] * (
        len(ranked) - 1
    )
    ax.bar(range(len(ranked)), ranked, color=colors, width=1.0)
    ax.set_xlabel("records, by score")
    ax.set_ylabel("score")
    verdict = f"record {match.match}" if match.match is not None else "no match"
    ax.set_title(f"eccentricity {match.eccentricity:.1f}: {verdict}")
    return ax


def plot_homer_statistics(
    members: Sequence[float],
    outsiders: Sequence[float],
    threshold: float = 3.0,
    ax: Axes | None = None,
) -> Axes:
    """Histograms of Homer's :math:`T` for pool members and outsiders.

    Parameters
    ----------
    members, outsiders : sequence of float
        ``HomerTest.t_statistic`` values.
    threshold : float
        Decision threshold, drawn as a line.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.hist(outsiders, bins=15, color=_REFERENCE, label="not in the pool")
    ax.hist(members, bins=15, color=_OBSERVED, alpha=0.8, label="in the pool")
    ax.axvline(threshold, color=_HIGHLIGHT, linestyle="--", label="threshold")
    ax.set_xlabel("$T$ statistic")
    ax.set_ylabel("individuals")
    ax.legend()
    return ax


def plot_membership_scores(attack: MembershipAttack, ax: Axes | None = None) -> Axes:
    """Histograms of the target's confidence on members and outsiders.

    Parameters
    ----------
    attack : MembershipAttack
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    bins = [i / 20 for i in range(21)]
    ax.hist(attack.outsider_scores, bins=bins, color=_REFERENCE, label="outsiders")
    ax.hist(attack.member_scores, bins=bins, color=_OBSERVED, alpha=0.7, label="members")
    ax.axvline(attack.threshold, color=_HIGHLIGHT, linestyle="--", label="shadow threshold")
    ax.set_xlabel("confidence in the true label")
    ax.set_ylabel("records")
    ax.set_title(f"advantage {attack.advantage:.2f}")
    ax.legend()
    return ax
