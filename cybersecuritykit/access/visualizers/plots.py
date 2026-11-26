"""Plotting functions for :mod:`cybersecuritykit.access`."""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes
from matplotlib.patches import FancyArrowPatch

from cybersecuritykit.access.core.base import (
    AccessMatrix,
    RBACSize,
    SafetyResult,
    SecurityLevel,
    TakeGrantGraph,
)

__all__: list[str] = [
    "plot_access_matrix",
    "plot_decisions",
    "plot_rbac_scaling",
    "plot_safety_growth",
    "plot_security_lattice",
    "plot_take_grant",
]

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_access_matrix(matrix: AccessMatrix, ax: Axes | None = None) -> Axes:
    """Lampson's matrix as a grid: rows are subjects, columns objects.

    Parameters
    ----------
    matrix : AccessMatrix
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    rows, cols = matrix.subjects, matrix.objects
    filled = [[1.0 if matrix.rights(s, o) else 0.0 for o in cols] for s in rows]
    ax.imshow(filled, cmap="Blues", vmin=0, vmax=3, aspect="auto")
    for i, s in enumerate(rows):
        for j, o in enumerate(cols):
            rights = matrix.rights(s, o)
            if rights:
                ax.text(j, i, ", ".join(sorted(rights)), ha="center", va="center", fontsize=8)
    ax.set_xticks(range(len(cols)), cols)
    ax.set_yticks(range(len(rows)), rows)
    ax.set_xlabel("object (a column is an access control list)")
    ax.set_ylabel("subject (a row is a capability list)")
    return ax


def _name(level: SecurityLevel) -> str:
    return f"{level.rank}:{{{','.join(sorted(level.categories))}}}"


def plot_security_lattice(
    levels: Sequence[SecurityLevel],
    highlight: Iterable[SecurityLevel] = (),
    ax: Axes | None = None,
) -> Axes:
    """Hasse diagram of a lattice of levels, bottom to top.

    An edge joins ``b`` to ``a`` when ``a`` covers ``b``: one more rank with
    the same categories, or one more category at the same rank.

    Parameters
    ----------
    levels : sequence of SecurityLevel
        Such as :func:`~cybersecuritykit.access.systems.blp.security_lattice`.
    highlight : iterable of SecurityLevel, optional
        Levels drawn in red, such as a subject's clearance.
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    marked = set(highlight)
    height = {
        lv: lv.rank * (1 + max(len(x.categories) for x in levels)) + len(lv.categories)
        for lv in levels
    }
    rows: dict[int, list[SecurityLevel]] = {}
    for lv in levels:
        rows.setdefault(height[lv], []).append(lv)
    where = {lv: (i - (len(row) - 1) / 2, h) for h, row in rows.items() for i, lv in enumerate(row)}
    for a in levels:
        for b in levels:
            rank_step = a.rank == b.rank + 1 and a.categories == b.categories
            cat_step = (
                a.rank == b.rank
                and b.categories < a.categories
                and len(a.categories) == len(b.categories) + 1
            )
            if rank_step or cat_step:
                (x0, y0), (x1, y1) = where[b], where[a]
                ax.plot([x0, x1], [y0, y1], color=_REFERENCE, linewidth=1, zorder=1)
    plain = [where[lv] for lv in levels if lv not in marked]
    hot = [where[lv] for lv in levels if lv in marked]
    ax.scatter([x for x, _ in plain], [y for _, y in plain], color=_OBSERVED, zorder=2)
    ax.scatter([x for x, _ in hot], [y for _, y in hot], color=_HIGHLIGHT, zorder=3)
    for lv in levels:
        x, y = where[lv]
        ax.text(x, y + 0.2, _name(lv), ha="center", fontsize=8)
    ax.set_axis_off()
    return ax


def plot_safety_growth(results: Sequence[SafetyResult], ax: Axes | None = None) -> Axes:
    """States an HRU safety search visits against its depth bound.

    The growth is why safety is decidable only for bounded systems: the
    search is exhaustive but its cost explodes.

    Parameters
    ----------
    results : sequence of SafetyResult
        Searches with increasing bounds.
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    depths = [r.depth for r in results]
    ax.plot(depths, [r.states for r in results], "o-", color=_OBSERVED, label="states visited")
    leaks = [(r.depth, r.states) for r in results if r.leaked]
    if leaks:
        ax.scatter(*zip(*leaks, strict=True), color=_HIGHLIGHT, zorder=3, label="leak found")
    ax.set_yscale("log")
    ax.set_xlabel("depth bound (commands)")
    ax.set_ylabel("protection states")
    ax.legend()
    return ax


def plot_take_grant(graph: TakeGrantGraph, ax: Axes | None = None) -> Axes:
    """A take-grant graph: subjects as filled dots, objects as rings.

    Parameters
    ----------
    graph : TakeGrantGraph
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    vertices = sorted(graph.subjects | graph.objects)
    n = len(vertices)
    where = {
        v: (math.cos(2 * math.pi * i / n), math.sin(2 * math.pi * i / n))
        for i, v in enumerate(vertices)
    }
    for source, target, right in sorted(graph.edges):
        (x0, y0), (x1, y1) = where[source], where[target]
        ax.add_patch(
            FancyArrowPatch(
                (x0, y0),
                (x1, y1),
                arrowstyle="-|>",
                mutation_scale=14,
                shrinkA=10,
                shrinkB=10,
                color=_REFERENCE,
            )
        )
        ax.text((x0 + x1) / 2, (y0 + y1) / 2, right, color=_HIGHLIGHT, ha="center")
    for v in vertices:
        x, y = where[v]
        subject = v in graph.subjects
        ax.plot(
            x,
            y,
            "o",
            markersize=12,
            color=_OBSERVED,
            markerfacecolor=_OBSERVED if subject else "white",
        )
        ax.text(x * 1.18, y * 1.18, v, ha="center", va="center")
    ax.set_xlim(-1.4, 1.4)
    ax.set_ylim(-1.4, 1.4)
    ax.set_aspect("equal")
    ax.set_axis_off()
    return ax


def plot_rbac_scaling(
    users: Sequence[int], sizes: Sequence[RBACSize], ax: Axes | None = None
) -> Axes:
    """Assignments an administrator maintains under RBAC and as a matrix.

    Parameters
    ----------
    users : sequence of int
        Number of users of each policy.
    sizes : sequence of RBACSize
        :func:`~cybersecuritykit.access.systems.rbac.rbac_size` of each policy.
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    if len(users) != len(sizes):
        raise ValueError("users and sizes must have the same length")
    ax = _axes(ax)
    rbac = [s.user_roles + s.role_permissions + s.hierarchy for s in sizes]
    ax.plot(users, rbac, "o-", color=_OBSERVED, label="RBAC assignments")
    ax.plot(
        users, [s.matrix_entries for s in sizes], "s--", color=_REFERENCE, label="matrix entries"
    )
    ax.set_xlabel("users")
    ax.set_ylabel("entries to administer")
    ax.legend()
    return ax


def plot_decisions(
    decisions: Sequence[bool],
    requests: Sequence[str],
    title: str = "",
    ax: Axes | None = None,
) -> Axes:
    """A request log as bars, blue where granted and red where denied.

    Parameters
    ----------
    decisions : sequence of bool
    requests : sequence of str
        A label per request, top to bottom.
    title : str, optional
    ax : matplotlib.axes.Axes, optional

    Returns
    -------
    matplotlib.axes.Axes
    """
    if len(decisions) != len(requests):
        raise ValueError("decisions and requests must have the same length")
    ax = _axes(ax)
    rows = range(len(decisions))
    ax.barh(rows, [1] * len(decisions), color=[_OBSERVED if d else _HIGHLIGHT for d in decisions])
    ax.set_yticks(rows, list(requests))
    ax.invert_yaxis()
    ax.set_xticks([])
    ax.set_xlabel("blue: granted, red: denied")
    ax.set_title(title)
    return ax
