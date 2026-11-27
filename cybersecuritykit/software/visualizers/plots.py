"""Matplotlib figures for :mod:`cybersecuritykit.software`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.software.core.base import (
    ASLRResult,
    FuzzResult,
    HeartbleedResult,
    Region,
    SmashResult,
)
from cybersecuritykit.software.systems.aslr import expected_attempts

__all__ = [
    "plot_aslr_attempts",
    "plot_coverage",
    "plot_leak",
    "plot_memory_map",
    "plot_smash_success",
]

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_memory_map(regions: Sequence[Region], ax: Axes | None = None) -> Axes:
    """Draw the toy VM's mapped regions as address bars labelled with permissions.

    Writable and executable regions are highlighted.

    Parameters
    ----------
    regions : sequence of Region
        From :func:`~cybersecuritykit.software.systems.vm.memory_map`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for i, region in enumerate(regions):
        both = "w" in region.permissions and "x" in region.permissions
        ax.barh(i, region.end - region.start, left=region.start,
                color=_HIGHLIGHT if both else _OBSERVED)  # fmt: skip
        ax.text(region.end, i, region.permissions, va="center", ha="left", family="monospace")
    ax.set_yticks(range(len(regions)), [r.name for r in regions])
    ax.set_xlabel("address")
    ax.xaxis.set_major_formatter(lambda x, _: f"0x{int(x):04x}")
    return ax


def plot_smash_success(results: Sequence[SmashResult], ax: Axes | None = None) -> Axes:
    """Plot measured and expected stack-smash success rates against sled length.

    Parameters
    ----------
    results : sequence of SmashResult
        From :func:`~cybersecuritykit.software.systems.overflow.stack_smash`, one per sled length.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    sleds = [r.sled_length for r in results]
    ax.plot(sleds, [r.success_rate for r in results], "o", color=_OBSERVED, label="measured")
    ax.plot(sleds, [r.expected_rate for r in results], "-", color=_REFERENCE, label="expected")
    ax.set_xlabel("NOP sled length (bytes)")
    ax.set_ylabel("success rate")
    ax.set_ylim(0, 1.05)
    ax.legend()
    return ax


def plot_aslr_attempts(results: Sequence[ASLRResult], ax: Axes | None = None) -> Axes:
    """Bar chart of attempts each ASLR brute force needed, with the expected mean.

    Parameters
    ----------
    results : sequence of ASLRResult
        From :func:`~cybersecuritykit.software.systems.aslr.aslr_brute_force`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    labels = [str(r.bits) for r in results]
    ax.bar(labels, [r.attempts for r in results], color=_OBSERVED, label="attempts")
    ax.plot(labels, [expected_attempts(r.bits, r.rerandomize) for r in results], "o-",
            color=_HIGHLIGHT, label="expected")  # fmt: skip
    ax.set_xlabel("bits of randomization")
    ax.set_ylabel("attempts")
    ax.legend()
    return ax


def plot_coverage(runs: Mapping[str, FuzzResult], ax: Axes | None = None) -> Axes:
    """Plot edges covered against executions for one or more fuzzing campaigns.

    Parameters
    ----------
    runs : mapping of str to FuzzResult
        Campaign name to result, from
        :func:`~cybersecuritykit.software.systems.fuzzing.random_fuzz` or
        :func:`~cybersecuritykit.software.systems.fuzzing.coverage_fuzz`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    for name, result in runs.items():
        history = result.coverage_history
        ax.step(range(1, len(history) + 1), history, where="post", label=name)
    ax.set_xlabel("executions")
    ax.set_ylabel("edges covered")
    ax.legend()
    return ax


def plot_leak(result: HeartbleedResult, ax: Axes | None = None) -> Axes:
    """Draw a heartbeat response byte by byte: echoed payload, then leaked memory.

    Parameters
    ----------
    result : HeartbleedResult
        From :func:`~cybersecuritykit.software.systems.heartbleed.heartbleed`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    echoed = len(result.response) - len(result.leaked)
    colors = [_OBSERVED if i < echoed else _HIGHLIGHT for i in range(len(result.response))]
    ax.bar(range(len(result.response)), list(result.response), color=colors)
    ax.set_xlabel("response byte")
    ax.set_ylabel("value")
    ax.set_title(f"{len(result.leaked)} bytes leaked")
    return ax
