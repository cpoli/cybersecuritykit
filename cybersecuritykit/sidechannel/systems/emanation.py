r"""Electromagnetic eavesdropping on a raster display (van Eck, 1985).

A video monitor draws its image one line at a time: the beam sweeps across
each row, pixel by pixel, then blanks while it returns. The drive current,
and so the radiated field, follows the pixel intensities. Wim van Eck showed
that a television set a few hundred metres away, with its line and frame
synchronization regenerated locally, displays the radiated picture. The
receiver only has to rediscover the timing: the signal :math:`x` is nearly
periodic with the line period :math:`P`, so the normalized autocorrelation

.. math::

   \rho(\ell) = \frac{\sum_i (x_i - \bar x)(x_{i+\ell} - \bar x)}{\sum_i (x_i - \bar x)^2}

peaks at :math:`\ell = P`. Folding the signal into rows of length :math:`P`
and averaging successive frames rebuilds the image and lifts it out of the
noise by a factor :math:`\sqrt{\text{frames}}`.

The simulation emits one real number per pixel; a real attack demodulates a
radio signal and has to fight drift between the two clocks.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.sidechannel.core.base import EmanationResult
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter

__all__: list[str] = ["raster_emanation", "van_eck_reconstruct"]


def _check_image(image: Sequence[Sequence[float]]) -> None:
    if not image or not image[0]:
        raise ValueError("image must have at least one row and one column")
    width = len(image[0])
    for row in image:
        if len(row) != width:
            raise ValueError("image rows must all have the same length")
        for v in row:
            _validation.probability(v, "pixel")


def raster_emanation(
    image: Sequence[Sequence[float]],
    *,
    frames: int = 8,
    blanking: int = 8,
    noise: float = 1.0,
    seed: int = DEFAULT_SEED,
) -> tuple[float, ...]:
    """The signal a raster display radiates while it repeatedly shows ``image``.

    Parameters
    ----------
    image : sequence of sequence of float
        Pixel intensities in :math:`[0, 1]`, one row per raster line.
    frames : int, default 8
        Frames captured, at least 1.
    blanking : int, default 8
        Dark samples at the end of every line while the beam returns.
    noise : float, default 1.0
        Standard deviation of the receiver noise on every sample.
    seed : int
        Seed of the noise.

    Returns
    -------
    tuple of float
        ``frames * rows * (columns + blanking)`` samples.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> sidechannel.raster_emanation([[1.0, 0.0]], frames=2, blanking=1, noise=0)
    (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    """
    _check_image(image)
    _validation.integer(frames, "frames", minimum=1)
    _validation.integer(blanking, "blanking")
    check_noise(noise)
    _validation.seed(seed)
    rng = random.Random(seed)
    line_blank = [0.0] * blanking
    frame = [float(v) for row in image for v in [*row, *line_blank]]
    return tuple(v + jitter(rng, noise) for _ in range(frames) for v in frame)


def van_eck_reconstruct(
    signal: Sequence[float], rows: int, *, min_lag: int = 8, max_lag: int = 128
) -> EmanationResult:
    """Rebuild the displayed image from its emanation, knowing only the number of lines.

    The line period is the shortest lag in ``[min_lag, max_lag]`` whose
    autocorrelation is within 10% of the largest one there, so that a
    multiple of the period is not chosen over the period itself.

    Parameters
    ----------
    signal : sequence of float
        From :func:`raster_emanation`.
    rows : int
        Raster lines per frame, at least 1 (the video mode is public).
    min_lag : int, default 8
        Smallest line period considered; shorter lags only see neighbouring pixels.
    max_lag : int, default 128
        Largest line period considered, smaller than the signal.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.EmanationResult
        The image has ``rows`` rows of ``line_period`` samples, blanking
        included, averaged over every whole frame in the signal.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> image = [[float(c < 5) for c in range(20)] for _ in range(12)]
    >>> signal = sidechannel.raster_emanation(image, noise=0.5)
    >>> sidechannel.van_eck_reconstruct(signal, 12).line_period
    28
    """
    _validation.integer(rows, "rows", minimum=1)
    _validation.integer(min_lag, "min_lag", minimum=1)
    _validation.integer(max_lag, "max_lag", minimum=min_lag)
    if max_lag >= len(signal):
        raise ValueError("max_lag must be smaller than the signal length")
    m = math.fsum(signal) / len(signal)
    x = [v - m for v in signal]
    energy = math.fsum(v * v for v in x)
    if energy == 0:
        raise ValueError("signal is constant")
    ac = tuple(
        math.fsum(a * b for a, b in zip(x, x[lag:], strict=False)) / energy
        for lag in range(max_lag + 1)
    )
    best = max(ac[min_lag:])
    period = next(lag for lag in range(min_lag, max_lag + 1) if ac[lag] >= 0.9 * best)
    frames = len(signal) // (period * rows)
    if frames == 0:
        raise ValueError("signal is shorter than one frame at the estimated line period")
    image = tuple(
        tuple(
            math.fsum(signal[f * rows * period + r * period + c] for f in range(frames)) / frames
            for c in range(period)
        )
        for r in range(rows)
    )
    return EmanationResult(line_period=period, image=image, autocorrelation=ac)
