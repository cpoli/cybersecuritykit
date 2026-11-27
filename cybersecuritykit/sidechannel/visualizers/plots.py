"""Matplotlib figures for :mod:`cybersecuritykit.sidechannel`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

from collections.abc import Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.sidechannel.core.base import (
    DFAResult,
    EmanationResult,
    ExponentRecoveryResult,
    FactorRecoveryResult,
    KeyByteResult,
    KeystrokeResult,
    ProbingResult,
    TVLAResult,
)

__all__ = [
    "plot_bit_margins",
    "plot_dfa_candidates",
    "plot_emanation",
    "plot_key_rank",
    "plot_key_scores",
    "plot_keystroke_ranking",
    "plot_probing_grid",
    "plot_trace",
    "plot_tvla",
]

_ONE = "#2563eb"
_ZERO = "#94a3b8"
_HIGHLIGHT = "#dc2626"
_SAFE = "#16a34a"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_bit_margins(
    result: ExponentRecoveryResult | FactorRecoveryResult,
    ax: Axes | None = None,
    *,
    title: str = "",
) -> Axes:
    """Per-bit decision statistic of a bit-by-bit key recovery.

    Bars above zero were read as 1 (blue), below zero as 0 (grey); bars near
    zero are the decisions the noise nearly flipped.

    Parameters
    ----------
    result : ExponentRecoveryResult or FactorRecoveryResult
        A result with ``margins``.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    margins = result.margins
    ax.bar(
        range(len(margins)), margins, color=[_ONE if m > 0 else _ZERO for m in margins], width=0.8
    )
    ax.axhline(0, color="black", linewidth=0.8)
    ax.set_xlabel("bit (from the top)")
    ax.set_ylabel("margin")
    if title:
        ax.set_title(title)
    return ax


def plot_trace(trace: Sequence[float], ax: Axes | None = None, *, title: str = "") -> Axes:
    """One power trace, sample by sample.

    Parameters
    ----------
    trace : sequence of float
        The samples.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(range(len(trace)), trace, color=_ONE, linewidth=0.9)
    ax.set_xlabel("sample")
    ax.set_ylabel("power")
    if title:
        ax.set_title(title)
    return ax


def plot_key_scores(
    guess: KeyByteResult, ax: Axes | None = None, *, correct: int | None = None, title: str = ""
) -> Axes:
    """Score of each of the 256 guesses for one key byte.

    Parameters
    ----------
    guess : ~cybersecuritykit.sidechannel.core.base.KeyByteResult
        The attack's scores.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    correct : int, optional
        The true key byte, highlighted in red.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    colors = [_HIGHLIGHT if g == correct else _ZERO for g in range(256)]
    ax.bar(range(256), guess.scores, color=colors, width=1.0)
    ax.set_xlim(-1, 256)
    ax.set_xlabel("key byte guess")
    ax.set_ylabel("score")
    if title:
        ax.set_title(title)
    return ax


def plot_key_rank(
    counts: Sequence[int], ranks: Sequence[int], ax: Axes | None = None, *, label: str = ""
) -> Axes:
    """Rank of the correct key byte as the attacker gathers more traces.

    Rank 0 means the attack names the right byte.

    Parameters
    ----------
    counts : sequence of int
        Number of traces used.
    ranks : sequence of int
        Rank of the correct byte with that many traces.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    label : str, optional
        Legend label, to compare several attacks on one axes.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(counts, ranks, marker="o", label=label or None)
    ax.set_xscale("log")
    ax.set_xlabel("traces")
    ax.set_ylabel("rank of the correct byte")
    if label:
        ax.legend()
    return ax


def plot_tvla(result: TVLAResult, ax: Axes | None = None, *, label: str = "") -> Axes:
    """Welch's t statistic per sample with the :math:`\\pm 4.5` pass band.

    Parameters
    ----------
    result : ~cybersecuritykit.sidechannel.core.base.TVLAResult
        The assessment.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    label : str, optional
        Legend label, to compare several devices on one axes.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(range(len(result.t)), result.t, label=label or None)
    for bound in (result.threshold, -result.threshold):
        ax.axhline(bound, color=_HIGHLIGHT, linestyle="--", linewidth=0.8)
    ax.set_xlabel("sample")
    ax.set_ylabel("t")
    if label:
        ax.legend()
    return ax


def plot_emanation(result: EmanationResult, ax: Axes | None = None, *, title: str = "") -> Axes:
    """The screen image rebuilt from an emanation.

    Parameters
    ----------
    result : ~cybersecuritykit.sidechannel.core.base.EmanationResult
        The reconstruction.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.imshow([list(row) for row in result.image], cmap="gray", aspect="auto")
    ax.set_xticks([])
    ax.set_yticks([])
    if title:
        ax.set_title(title)
    return ax


def plot_dfa_candidates(result: DFAResult, ax: Axes | None = None, *, title: str = "") -> Axes:
    """Surviving last-round key candidates for each byte after the faults.

    Parameters
    ----------
    result : ~cybersecuritykit.sidechannel.core.base.DFAResult
        The analysis.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    sizes = [len(c) for c in result.candidates]
    ax.bar(range(len(sizes)), sizes, color=[_SAFE if s == 1 else _ZERO for s in sizes])
    ax.set_yscale("log")
    ax.set_xlabel("key byte")
    ax.set_ylabel("candidates left")
    if title:
        ax.set_title(title)
    return ax


def plot_keystroke_ranking(
    result: KeystrokeResult, ax: Axes | None = None, *, top: int = 10, highlight: str = ""
) -> Axes:
    """The most likely dictionary words, best at the top.

    Parameters
    ----------
    result : ~cybersecuritykit.sidechannel.core.base.KeystrokeResult
        The ranking.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    top : int, default 10
        Words to show.
    highlight : str, optional
        The true password, drawn in red.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    words = result.candidates[:top]
    scores = result.log_likelihoods[:top]
    y = range(len(words))
    ax.barh(y, scores, color=[_HIGHLIGHT if w == highlight else _ZERO for w in words])
    ax.set_yticks(list(y), list(words))
    ax.invert_yaxis()
    ax.set_xlabel("log-likelihood")
    return ax


def plot_probing_grid(results: Sequence[ProbingResult], ax: Axes | None = None) -> Axes:
    """Which share and probe counts a gadget survives.

    Parameters
    ----------
    results : sequence of ~cybersecuritykit.sidechannel.core.base.ProbingResult
        Exhaustive checks, typically over a grid of shares and probes.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for r in results:
        ax.scatter(
            r.shares,
            r.probes,
            s=200,
            marker="o" if r.secure else "X",
            color=_SAFE if r.secure else _HIGHLIGHT,
        )
    ax.set_xlabel("shares")
    ax.set_ylabel("probes")
    ax.set_xticks(sorted({r.shares for r in results}))
    ax.set_yticks(sorted({r.probes for r in results}))
    ax.set_title("secure (o) or leaking (x)")
    return ax
