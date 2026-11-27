"""Matplotlib figures for :mod:`cybersecuritykit.network`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.network.core.base import (
    AsGraph,
    HijackResult,
    MarkingResult,
    ObserverView,
    ScanOrder,
    ScanResult,
    Traffic,
)
from cybersecuritykit.network.systems.amplification import AMPLIFICATION_FACTORS

__all__ = [
    "plot_amplification_factors",
    "plot_as_graph",
    "plot_marks",
    "plot_observer_views",
    "plot_scan_order",
    "plot_scan_result",
    "plot_traffic",
]

_PRIMARY = "#2563eb"
_MUTED = "#94a3b8"
_HIGHLIGHT = "#dc2626"
_STATE_COLORS = {
    "open": "#16a34a",
    "closed": _MUTED,
    "filtered": "#f59e0b",
    "open|filtered": "#a855f7",
    "unfiltered": _PRIMARY,
}


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_traffic(traffic: Traffic, *, bin_width: float = 1.0, ax: Axes | None = None) -> Axes:
    """Packets per time bin of ``traffic``, one stacked colour per label.

    Parameters
    ----------
    traffic : Traffic
        Any trace, such as one from
        :func:`~cybersecuritykit.network.systems.traffic.benign_traffic`.
    bin_width : float, optional
        Bin width in seconds.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if not bin_width > 0:
        raise ValueError("bin_width must be positive")
    ax = _axes(ax)
    bins = max(1, math.ceil((traffic.end - traffic.start) / bin_width))
    edges = [traffic.start + i * bin_width for i in range(bins)]
    bottom = [0] * bins
    for label in traffic.labels:
        counts = [0] * bins
        for packet in traffic.labelled(label).packets:
            counts[min(bins - 1, int((packet.time - traffic.start) / bin_width))] += 1
        ax.bar(edges, counts, bin_width, bottom=bottom, align="edge", label=label)
        bottom = [b + c for b, c in zip(bottom, counts, strict=True)]
    ax.set_xlabel("time (s)")
    ax.set_ylabel(f"packets per {bin_width:g} s")
    ax.legend()
    return ax


def plot_scan_result(result: ScanResult, ax: Axes | None = None) -> Axes:
    """One bar per probed port, coloured by the scan's verdict.

    Parameters
    ----------
    result : cybersecuritykit.network.core.base.ScanResult
        From :func:`~cybersecuritykit.network.systems.scanning.port_scan`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ports = [str(port) for port, _ in result.states]
    colors = [_STATE_COLORS[state] for _, state in result.states]
    ax.bar(ports, [1] * len(ports), color=colors)
    for state in dict.fromkeys(state for _, state in result.states):
        ax.bar([ports[0]], [0], color=_STATE_COLORS[state], label=state)
    ax.set_yticks([])
    ax.set_xlabel("port")
    ax.set_title(f"{result.kind} scan: {result.probes} probes, {result.logged} logged")
    ax.legend(fontsize="small")
    return ax


def plot_scan_order(order: ScanOrder, ax: Axes | None = None) -> Axes:
    """Address index against probe number for a ZMap-style scan order.

    Parameters
    ----------
    order : ScanOrder
        From :func:`~cybersecuritykit.network.systems.zmap.cyclic_scan_order`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    base = int(ipaddress.IPv4Network(order.prefix).network_address)
    index = [int(ipaddress.IPv4Address(a)) - base for a in order.addresses]
    ax.plot(range(len(index)), index, ".", color=_PRIMARY, markersize=3)
    ax.set_xlabel("probe number")
    ax.set_ylabel(f"address index in {order.prefix}")
    ax.set_title(f"g = {order.generator} mod p = {order.prime}")
    return ax


def plot_marks(result: MarkingResult, ax: Axes | None = None) -> Axes:
    """Packets whose surviving mark came from each router, against ``p(1-p)^k``.

    Parameters
    ----------
    result : MarkingResult
        From :func:`~cybersecuritykit.network.systems.marking.packet_marking`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    k = range(len(result.marks))
    ax.bar(k, result.marks, color=_PRIMARY, label="observed")
    expected = [result.packets * result.p * (1 - result.p) ** i for i in k]
    ax.plot(k, expected, "o-", color=_HIGHLIGHT, label="$n\\,p(1-p)^k$")
    ax.set_xlabel("router distance k from the victim")
    ax.set_ylabel("packets")
    ax.legend()
    return ax


def plot_as_graph(
    graph: AsGraph, hijack: HijackResult | None = None, ax: Axes | None = None
) -> Axes:
    """Draw an AS graph on a circle, marking ASes a hijack captured.

    Parameters
    ----------
    graph : AsGraph
        From :func:`~cybersecuritykit.network.systems.bgp.random_as_graph`.
    hijack : HijackResult, optional
        From :func:`~cybersecuritykit.network.systems.bgp.bgp_hijack`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    n = len(graph.asns)
    xy = {
        asn: (math.cos(2 * math.pi * i / n), math.sin(2 * math.pi * i / n))
        for i, asn in enumerate(graph.asns)
    }
    for a, b in graph.links:
        ax.plot([xy[a][0], xy[b][0]], [xy[a][1], xy[b][1]], color=_MUTED, lw=0.8, zorder=1)
    captured = set(hijack.hijacked) if hijack else set()
    special = {hijack.victim: "#16a34a", hijack.attacker: _HIGHLIGHT} if hijack else {}
    for asn, (x, y) in xy.items():
        color = special.get(asn, _HIGHLIGHT if asn in captured else _PRIMARY)
        ax.scatter([x], [y], s=380, color=color, edgecolor="black" if asn in special else color,
                   zorder=2)  # fmt: skip
        ax.annotate(str(asn), (x, y), ha="center", va="center", fontsize=6, color="white",
                    zorder=3)  # fmt: skip
    ax.set_aspect("equal")
    ax.set_axis_off()
    if hijack:
        ax.set_title(f"{hijack.announced}: {len(captured)} of {n - 2} ASes hijacked")
    return ax


def plot_amplification_factors(
    factors: Mapping[str, float] = AMPLIFICATION_FACTORS, ax: Axes | None = None
) -> Axes:
    """Horizontal bars of bandwidth amplification factors, on a log scale.

    Parameters
    ----------
    factors : mapping of str to float, optional
        Protocol to BAF; Rossow's table by default.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ordered = sorted(factors.items(), key=lambda item: item[1])
    ax.barh([name for name, _ in ordered], [value for _, value in ordered], color=_PRIMARY)
    ax.set_xscale("log")
    ax.set_xlabel("bandwidth amplification factor")
    return ax


def plot_observer_views(
    views: Sequence[ObserverView], labels: Sequence[str], ax: Axes | None = None
) -> Axes:
    """Fraction of visited names an on-path observer learns, one bar per setting.

    Parameters
    ----------
    views : sequence of ObserverView
        From :func:`~cybersecuritykit.network.systems.doh.doh_observer`.
    labels : sequence of str
        One label per view.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    if len(views) != len(labels):
        raise ValueError("views and labels must have the same length")
    ax = _axes(ax)
    ax.bar(list(labels), [view.fraction for view in views], color=_PRIMARY)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("fraction of names learned")
    return ax
