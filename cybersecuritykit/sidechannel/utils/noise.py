"""Seeded measurement noise for the simulated devices."""

import random

from cybersecuritykit import _validation

__all__: list[str] = ["check_noise", "jitter"]


def check_noise(value: float, name: str = "noise") -> None:
    """Validate a noise level: zero, or a positive finite real number.

    Raises
    ------
    TypeError
        ``value`` is not a real number (booleans included).
    ValueError
        ``value`` is negative or infinite.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value == 0:
        return
    _validation.positive(value, name)


def jitter(rng: random.Random, sigma: float) -> float:
    """One Gaussian noise sample of standard deviation ``sigma``; exactly ``0.0`` when it is 0."""
    return rng.gauss(0.0, sigma) if sigma else 0.0
