"""Matplotlib figures for :mod:`cybersecuritykit.protocols`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

import textwrap
from collections.abc import Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.protocols.core.base import (
    BleichenbacherResult,
    DolevYaoResult,
    KRACKResult,
    ProtocolMessage,
    RatchetCompromise,
)

__all__ = [
    "plot_interval_narrowing",
    "plot_knowledge_growth",
    "plot_nonce_reuse",
    "plot_ratchet_compromise",
    "plot_sequence_diagram",
]

_HONEST = "#2563eb"
_ATTACKER = "#dc2626"
_NEUTRAL = "#94a3b8"
_SAFE = "#16a34a"
_ATTACKERS = frozenset({"M", "I", "E"})


def _is_attacker(name: str) -> bool:
    return name.split("(")[0] in _ATTACKERS


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_sequence_diagram(
    transcript: Sequence[ProtocolMessage], ax: Axes | None = None, *, title: str = ""
) -> Axes:
    """Message sequence chart of a protocol transcript.

    One vertical lifeline per participant, in order of first appearance;
    each message is an arrow labelled with its step and content. Messages
    from an attacker (``M``, ``I`` or ``E``, also ``M(B)`` for M posing as B)
    are red; a participant's
    message to itself (an abort or a check) is a marker on its lifeline.
    Long labels are wrapped.

    Parameters
    ----------
    transcript : sequence of ProtocolMessage
        The ``transcript`` field of any protocol result.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.
    title : str, optional
        Axes title.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    names: list[str] = []
    for m in transcript:
        for who in (m.sender, m.receiver):
            if who not in names:
                names.append(who)
    column = {name: i for i, name in enumerate(names)}
    depth = len(transcript) + 1
    for name, x in column.items():
        ax.plot([x, x], [0.5, -depth], color=_NEUTRAL, lw=1)
        colour = _ATTACKER if _is_attacker(name) else _HONEST
        ax.text(x, 0.8, name, ha="center", va="bottom", fontweight="bold", color=colour)
    for m in transcript:
        y = -m.step
        label = textwrap.fill(f"{m.step}. {m.label}", 48)
        colour = _ATTACKER if _is_attacker(m.sender) else _HONEST
        x0, x1 = column[m.sender], column[m.receiver]
        if x0 == x1:
            ax.plot([x0], [y], marker="s", color=colour)
            ax.text(x0 + 0.08, y, label, va="center", fontsize=7)
            continue
        ax.annotate(
            "", xy=(x1, y), xytext=(x0, y), arrowprops={"arrowstyle": "->", "color": colour}
        )
        ax.text((x0 + x1) / 2, y + 0.08, label, ha="center", va="bottom", fontsize=7)
    ax.set_xlim(-0.6, max(len(names) - 0.4, 0.6))
    ax.set_ylim(-depth, 1.4)
    ax.set_axis_off()
    ax.set_title(title)
    return ax


def plot_interval_narrowing(result: BleichenbacherResult, ax: Axes | None = None) -> Axes:
    """Width of Bleichenbacher's candidate intervals after each step.

    Parameters
    ----------
    result : BleichenbacherResult
        The output of :func:`~cybersecuritykit.protocols.systems.rsa.bleichenbacher_attack`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(range(len(result.interval_bits)), result.interval_bits, marker="o", color=_HONEST)
    ax.axhline(0, color=_NEUTRAL, lw=1, ls="--")
    ax.set_xlabel("narrowing step")
    ax.set_ylabel(r"$\log_2$ of candidate width")
    ax.set_title(f"{result.queries} oracle queries")
    return ax


def plot_knowledge_growth(result: DolevYaoResult, ax: Axes | None = None) -> Axes:
    """Size of the Dolev-Yao attacker's knowledge after each analysis round.

    Parameters
    ----------
    result : DolevYaoResult
        The output of :func:`~cybersecuritykit.protocols.systems.dolev_yao.dolev_yao`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    colour = _ATTACKER if result.derivable else _SAFE
    ax.step(range(len(result.sizes)), result.sizes, where="post", marker="o", color=colour)
    ax.set_xlabel("analysis round")
    ax.set_ylabel("known terms")
    verdict = "derivable" if result.derivable else "not derivable"
    ax.set_title(f"target {verdict}")
    return ax


def plot_ratchet_compromise(result: RatchetCompromise, ax: Axes | None = None) -> Axes:
    """Which messages an attacker with a copied ratchet state can read.

    Parameters
    ----------
    result : RatchetCompromise
        The output of :func:`~cybersecuritykit.protocols.systems.signal.ratchet_compromise`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    colours = [_ATTACKER if read else _SAFE for read in result.decryptable]
    ax.bar(range(len(colours)), [1] * len(colours), color=colours)
    ax.axvline(result.compromised_at - 0.5, color="black", ls="--", lw=1)
    ax.set_xticks(range(len(colours)), [f"{i}\n{s}" for i, s in enumerate(result.senders)])
    ax.set_yticks([])
    ax.set_xlabel("message (index, sender)")
    ax.set_title(f"state copied before message {result.compromised_at}; red = readable")
    return ax


def plot_nonce_reuse(result: KRACKResult, ax: Axes | None = None) -> Axes:
    """Packet number of each data frame, with reused keystreams marked.

    Parameters
    ----------
    result : KRACKResult
        The output of :func:`~cybersecuritykit.protocols.systems.krack.krack_attack`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    reused = {i for pair in result.reused for i in pair}
    colours = [_ATTACKER if i in reused else _HONEST for i in range(len(result.nonces))]
    ax.bar(range(len(result.nonces)), result.nonces, color=colours)
    ax.set_xlabel("data frame")
    ax.set_ylabel("packet number (nonce)")
    state = "patched" if result.patched else "vulnerable"
    ax.set_title(f"{state}: {len(result.reused)} reused nonce pairs")
    return ax
