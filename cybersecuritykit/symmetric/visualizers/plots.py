"""Plotting functions for :mod:`cybersecuritykit.symmetric`."""

from __future__ import annotations

from collections.abc import Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.symmetric.core.base import (
    AvalancheResult,
    KeyRecoveryResult,
    LinearComplexityResult,
    LubyRackoffResult,
    Sweet32Result,
)

__all__: list[str] = [
    "plot_avalanche",
    "plot_block_pattern",
    "plot_collisions",
    "plot_distinguisher_advantage",
    "plot_key_scores",
    "plot_linear_complexity",
    "plot_sbox_table",
]

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_avalanche(result: AvalancheResult, ax: Axes | None = None) -> Axes:
    """Heat map of the probability that flipping input bit *i* flips output bit *j*.

    A cipher with full diffusion is uniformly 1/2 (Shannon, 1949).

    Parameters
    ----------
    result : AvalancheResult
        From :func:`~cybersecuritykit.symmetric.systems.spn.avalanche`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    image = ax.imshow(result.flip_probability, vmin=0, vmax=1, cmap="RdBu_r")
    ax.figure.colorbar(image, ax=ax, label="flip probability")
    ax.set_xlabel("output bit")
    ax.set_ylabel("flipped input bit")
    ax.set_title(f"mean {result.mean_flipped:.2f} of {result.block_bits} bits flip")
    return ax


def plot_sbox_table(
    table: Sequence[Sequence[int]], title: str = "", ax: Axes | None = None
) -> Axes:
    """Heat map of an S-box difference distribution or linear approximation table.

    Parameters
    ----------
    table : sequence of sequence of int
        From :func:`~cybersecuritykit.symmetric.systems.differential.difference_distribution_table`
        or :func:`~cybersecuritykit.symmetric.systems.linear.linear_approximation_table`.
    title : str, optional
        Axes title.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    rows = [list(row) for row in table]
    image = ax.imshow(rows, cmap="viridis")
    ax.figure.colorbar(image, ax=ax)
    for i, row in enumerate(rows):
        for j, value in enumerate(row):
            ax.text(j, i, str(value), ha="center", va="center", fontsize=6, color="white")
    ax.set_xlabel("output difference / mask")
    ax.set_ylabel("input difference / mask")
    ax.set_title(title)
    return ax


def plot_key_scores(
    result: KeyRecoveryResult, true_key: int | None = None, ax: Axes | None = None
) -> Axes:
    """Bar chart of the score of every 8-bit partial-key guess.

    Parameters
    ----------
    result : KeyRecoveryResult
        From :func:`~cybersecuritykit.symmetric.systems.differential.differential_attack` or
        :func:`~cybersecuritykit.symmetric.systems.linear.linear_attack`.
    true_key : int, optional
        The real ``round_keys[4] & 0x0F0F``, highlighted when given.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.bar(range(len(result.scores)), result.scores, color=_REFERENCE, width=1.0)
    if true_key is not None:
        index = (true_key >> 8 & 0xF) << 4 | (true_key & 0xF)
        ax.bar([index], [result.scores[index]], color=_HIGHLIGHT, width=1.0, label="true key")
        ax.legend()
    ax.set_xlabel("guess (nibble 2, nibble 4)")
    ax.set_ylabel("score")
    ax.set_title(f"best guess 0x{result.partial_key:04X} from {result.samples} texts")
    return ax


def plot_linear_complexity(result: LinearComplexityResult, ax: Axes | None = None) -> Axes:
    """Linear complexity profile beside the :math:`n/2` line of a random sequence.

    Parameters
    ----------
    result : LinearComplexityResult
        From :func:`~cybersecuritykit.symmetric.systems.lfsr.berlekamp_massey`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    xs = range(1, len(result.profile) + 1)
    ax.step(xs, result.profile, where="post", color=_OBSERVED, label="L(n)")
    ax.plot(xs, [x / 2 for x in xs], "--", color=_REFERENCE, label="n / 2")
    ax.set_xlabel("bits seen n")
    ax.set_ylabel("linear complexity")
    ax.set_title(f"L = {result.linear_complexity}")
    ax.legend()
    return ax


def plot_distinguisher_advantage(
    results: Sequence[LubyRackoffResult], ax: Axes | None = None
) -> Axes:
    """Distinguishing advantage against the number of Feistel rounds.

    Parameters
    ----------
    results : sequence of LubyRackoffResult
        From :func:`~cybersecuritykit.symmetric.systems.luby_rackoff.luby_rackoff_distinguisher`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.bar([r.rounds for r in results], [r.advantage for r in results], color=_OBSERVED)
    ax.set_xlabel("Feistel rounds")
    ax.set_ylabel("advantage")
    ax.set_ylim(0, 1)
    return ax


def plot_collisions(results: Sequence[Sweet32Result], ax: Axes | None = None) -> Axes:
    """Observed ciphertext-block collisions against the birthday estimate.

    Parameters
    ----------
    results : sequence of Sweet32Result
        From :func:`~cybersecuritykit.symmetric.systems.sweet32.sweet32_attack` at several
        traffic volumes.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    blocks = [r.blocks for r in results]
    ax.plot(blocks, [r.collisions for r in results], "o", color=_OBSERVED, label="observed")
    ax.plot(
        blocks,
        [r.expected_collisions for r in results],
        "-",
        color=_HIGHLIGHT,
        label="N(N-1)/2^(n+1)",
    )
    ax.set_xlabel("ciphertext blocks N")
    ax.set_ylabel("collisions")
    ax.legend()
    return ax


def plot_block_pattern(data: bytes, block_size: int, width: int, ax: Axes | None = None) -> Axes:
    """Draw a byte string as a grid of blocks, coloured by block value.

    Repeated blocks get the same colour, which is how ECB leaks the
    structure of an image.

    Parameters
    ----------
    data : bytes
        Plaintext or ciphertext; a trailing partial block is dropped.
    block_size : int
        Block size in bytes.
    width : int
        Blocks per row.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    blocks = [data[i : i + block_size] for i in range(0, len(data) - block_size + 1, block_size)]
    labels: dict[bytes, int] = {}
    values = [labels.setdefault(b, len(labels)) for b in blocks]
    rows = [values[i : i + width] for i in range(0, len(values) - width + 1, width)]
    ax.imshow(rows, cmap="tab20", interpolation="nearest")
    ax.set_xticks([])
    ax.set_yticks([])
    ax.set_title(f"{len(labels)} distinct blocks of {len(blocks)}")
    return ax
