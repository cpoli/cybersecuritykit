"""Input checks shared by the detectors of :mod:`cybersecuritykit.detection`."""

import math
from collections.abc import Iterable

from cybersecuritykit.detection.core.base import Alert
from cybersecuritykit.network.core.base import Traffic

__all__ = ["check_alerts", "check_bools", "check_scores", "check_traffic"]


def check_traffic(value: Traffic, name: str = "traffic") -> Traffic:
    """Require a :class:`~cybersecuritykit.network.core.base.Traffic` trace."""
    if not isinstance(value, Traffic):
        raise TypeError(f"{name} must be a Traffic trace, not {type(value).__name__}")
    return value


def check_alerts(values: Iterable[Alert], name: str = "alerts") -> tuple[Alert, ...]:
    """Require an iterable of :class:`~cybersecuritykit.detection.core.base.Alert`."""
    alerts = tuple(values)
    for alert in alerts:
        if not isinstance(alert, Alert):
            raise TypeError(f"{name} must hold Alert records, not {type(alert).__name__}")
    return alerts


def check_bools(values: Iterable[bool], name: str) -> tuple[bool, ...]:
    """Require an iterable of booleans, such as decisions or ground truth."""
    flags = tuple(values)
    for flag in flags:
        if not isinstance(flag, bool):
            raise TypeError(f"{name} must hold booleans, not {type(flag).__name__}")
    return flags


def check_scores(values: Iterable[float], name: str = "scores") -> tuple[float, ...]:
    """Require finite real numbers; booleans are rejected."""
    scores = tuple(values)
    for score in scores:
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise TypeError(f"{name} must hold real numbers")
        if not math.isfinite(score):
            raise ValueError(f"{name} must be finite")
    return tuple(float(score) for score in scores)
