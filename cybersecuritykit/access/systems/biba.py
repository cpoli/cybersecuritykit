"""Biba's integrity models (1977).

K. J. Biba, *Integrity Considerations for Secure Computer Systems*, MITRE
Technical Report MTR-3153, ESD-TR-76-372 (April 1977). Integrity is the dual
of confidentiality: a high-integrity subject must not be corrupted by
low-integrity data. The *strict integrity* policy forbids reading down and
writing up, the exact mirror of Bell-LaPadula. The *low-water-mark* policy
lets the subject read anything but drops its level to the meet of its level
and what it read, so it can no longer write where it used to.
"""

from collections.abc import Sequence

from cybersecuritykit.access.core.base import SecurityLevel
from cybersecuritykit.access.systems.blp import dominates, level_meet

__all__ = ["BIBA_MODES", "biba_allows", "biba_low_water_mark"]

BIBA_MODES = ("read", "write", "invoke")
"""The Biba access modes (observe, modify, invoke another subject)."""


def biba_allows(subject: SecurityLevel, obj: SecurityLevel, mode: str) -> bool:
    """Whether strict integrity lets ``subject`` access ``obj`` in ``mode``.

    ``"read"`` needs the object to dominate the subject (no read down);
    ``"write"`` and ``"invoke"`` need the subject to dominate the object or
    the invoked subject (no write up).

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> high, low = access.security_level(2), access.security_level(0)
    >>> access.biba_allows(high, low, "read"), access.biba_allows(high, low, "write")
    (False, True)
    """
    if mode not in BIBA_MODES:
        raise ValueError(f"mode must be one of {BIBA_MODES}")
    if mode == "read":
        return dominates(obj, subject)
    return dominates(subject, obj)


def biba_low_water_mark(
    start: SecurityLevel, reads: Sequence[SecurityLevel]
) -> tuple[SecurityLevel, ...]:
    """The subject's level before and after each read under the low-water mark.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> high, low = access.security_level(2), access.security_level(0)
    >>> [level.rank for level in access.biba_low_water_mark(high, [low, high])]
    [2, 0, 0]
    """
    trace = [level_meet(start, start)]
    for level in reads:
        trace.append(level_meet(trace[-1], level))
    return tuple(trace)
