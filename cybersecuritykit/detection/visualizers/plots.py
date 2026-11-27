"""Matplotlib figures for :mod:`cybersecuritykit.detection`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.detection.core.base import (
    CorrelationResult,
    CusumResult,
    RocCurve,
    SearchResult,
    TrwResult,
)
from cybersecuritykit.detection.systems.baserate import bayesian_detection_rate

__all__ = [
    "plot_base_rate",
    "plot_cusum",
    "plot_meta_alerts",
    "plot_roc",
    "plot_scores",
    "plot_search_steps",
    "plot_trw",
]

_PRIMARY = "#2563eb"
_MUTED = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_roc(
    curves: Sequence[RocCurve], *, labels: Sequence[str] = (), ax: Axes | None = None
) -> Axes:
    """ROC curves with their areas, against the chance diagonal.

    Parameters
    ----------
    curves : sequence of RocCurve
        From :func:`~cybersecuritykit.detection.systems.roc.roc_curve` or
        :func:`~cybersecuritykit.detection.systems.roc.binormal_roc`.
    labels : sequence of str, optional
        One legend label per curve; the area is appended.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if labels and len(labels) != len(curves):
        raise ValueError("labels must match curves")
    ax = _axes(ax)
    ax.plot([0, 1], [0, 1], color=_MUTED, linestyle="--", label="chance")
    for i, curve in enumerate(curves):
        name = labels[i] if labels else f"curve {i + 1}"
        ax.plot(curve.fpr, curve.tpr, label=f"{name} (AUC {curve.auc:.3f})")
    ax.set_xlabel("false-positive rate")
    ax.set_ylabel("true-positive rate")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.02)
    ax.legend(loc="lower right")
    return ax


def plot_base_rate(
    base_rates: Sequence[float],
    fprs: Sequence[float],
    *,
    tpr: float = 1.0,
    ax: Axes | None = None,
) -> Axes:
    """:math:`P(I \\mid A)` against the false-alarm rate, one line per base rate.

    Parameters
    ----------
    base_rates : sequence of float
        Prior probabilities of intrusion.
    fprs : sequence of float
        False-alarm rates for the horizontal (log) axis, all above 0.
    tpr : float, optional
        Detection rate.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if not fprs or min(fprs) <= 0:
        raise ValueError("fprs must be non-empty and above 0")
    ax = _axes(ax)
    for base in base_rates:
        values = [bayesian_detection_rate(base, tpr, f).p_intrusion_given_alarm for f in fprs]
        ax.plot(fprs, values, label=f"base rate {base:g}")
    ax.axhline(0.5, color=_MUTED, linestyle=":")
    ax.set_xscale("log")
    ax.set_xlabel("false-alarm rate P(A | not I)")
    ax.set_ylabel("P(I | A)")
    ax.set_ylim(0, 1.02)
    ax.legend()
    return ax


def plot_cusum(result: CusumResult, *, ax: Axes | None = None) -> Axes:
    """The CUSUM statistic per interval, its threshold, and the alarm.

    Parameters
    ----------
    result : CusumResult
        From :func:`~cybersecuritykit.detection.systems.cusum.syn_fin_cusum`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.step(result.times, result.statistic, where="post", color=_PRIMARY, label="y_n")
    ax.axhline(result.threshold, color=_MUTED, linestyle="--", label="threshold N")
    if result.alarm_time is not None:
        ax.axvline(result.alarm_time, color=_HIGHLIGHT, label="alarm")
    ax.set_xlabel("time (s)")
    ax.set_ylabel("CUSUM statistic")
    ax.legend()
    return ax


def plot_trw(result: TrwResult, *, ax: Axes | None = None) -> Axes:
    """Each source's likelihood-ratio walk between the two thresholds (log scale).

    Parameters
    ----------
    result : TrwResult
        From :func:`~cybersecuritykit.detection.systems.trw.threshold_random_walk`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for decision in result.decisions:
        color = _HIGHLIGHT if decision.decision == "scanner" else _PRIMARY
        if decision.decision == "pending":
            color = _MUTED
        ax.plot(
            range(len(decision.ratios) + 1),
            [1.0, *decision.ratios],
            color=color,
            marker="o",
            markersize=3,
            alpha=0.7,
        )
    ax.axhline(result.eta1, color=_HIGHLIGHT, linestyle="--", label="eta1: scanner")
    ax.axhline(result.eta0, color=_PRIMARY, linestyle="--", label="eta0: benign")
    ax.set_yscale("log")
    ax.set_xlabel("first-contact attempts")
    ax.set_ylabel("likelihood ratio")
    ax.legend()
    return ax


def plot_scores(
    scores: Sequence[float],
    labels: Sequence[bool],
    *,
    threshold: float | None = None,
    bins: int = 20,
    ax: Axes | None = None,
) -> Axes:
    """Histograms of an anomaly score for normal and attack items.

    Parameters
    ----------
    scores : sequence of float
        One score per item, higher meaning more anomalous.
    labels : sequence of bool
        Ground truth per item, ``True`` for an attack.
    threshold : float, optional
        Draw the alarm threshold.
    bins : int, optional
        Histogram bins.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if len(scores) != len(labels) or not scores:
        raise ValueError("scores and labels must be non-empty and of equal length")
    ax = _axes(ax)
    low, high = min(scores), max(scores)
    if math.isclose(low, high):
        high = low + 1.0
    edges = [low + (high - low) * i / bins for i in range(bins + 1)]
    normal = [s for s, attack in zip(scores, labels, strict=True) if not attack]
    attacks = [s for s, attack in zip(scores, labels, strict=True) if attack]
    ax.hist(normal, bins=edges, color=_PRIMARY, alpha=0.6, label="normal")
    ax.hist(attacks, bins=edges, color=_HIGHLIGHT, alpha=0.6, label="attack")
    if threshold is not None:
        ax.axvline(threshold, color="black", linestyle="--", label="threshold")
    ax.set_xlabel("score")
    ax.set_ylabel("items")
    ax.legend()
    return ax


def plot_search_steps(
    results: Sequence[SearchResult], names: Sequence[str], *, ax: Axes | None = None
) -> Axes:
    """Comparisons per text byte made by each search algorithm.

    Parameters
    ----------
    results : sequence of SearchResult
        One per algorithm, on the same text.
    names : sequence of str
        Algorithm names.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if len(results) != len(names):
        raise ValueError("names must match results")
    ax = _axes(ax)
    ratios = [r.steps / r.text_length if r.text_length else 0.0 for r in results]
    ax.bar(list(names), ratios, color=_PRIMARY)
    ax.axhline(1.0, color=_MUTED, linestyle=":")
    ax.set_ylabel("comparisons per text byte")
    return ax


def plot_meta_alerts(result: CorrelationResult, *, ax: Axes | None = None) -> Axes:
    """Alerts over time, one row per meta-alert, coloured by sensor.

    Parameters
    ----------
    result : CorrelationResult
        From :func:`~cybersecuritykit.detection.systems.correlation.correlate_alerts`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    sensors = sorted({a.sensor for m in result.meta_alerts for a in m.alerts})
    palette = [_PRIMARY, _HIGHLIGHT, "#16a34a", "#f59e0b", "#a855f7", _MUTED]
    colors = {sensor: palette[i % len(palette)] for i, sensor in enumerate(sensors)}
    for row, meta in enumerate(result.meta_alerts):
        ax.plot([meta.start, meta.end], [row, row], color=_MUTED, linewidth=1)
        for alert in meta.alerts:
            ax.scatter(alert.time, row, color=colors[alert.sensor], s=18, zorder=3)
    for sensor in sensors:
        ax.scatter([], [], color=colors[sensor], label=sensor)
    ax.set_xlabel("time (s)")
    ax.set_ylabel("meta-alert")
    if sensors:
        ax.legend()
    return ax
