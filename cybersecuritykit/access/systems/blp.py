"""Bell and LaPadula's confidentiality model on a lattice of levels (1973).

D. E. Bell and L. J. LaPadula, *Secure Computer Systems: Mathematical
Foundations*, MITRE Technical Report MTR-2547, Vol. I (1973). Subjects have
clearances and objects classifications, both levels :math:`(r, C)` of a rank
and a set of categories. Level :math:`a` dominates :math:`b` when
:math:`r_a \\ge r_b` and :math:`C_a \\supseteq C_b`; these levels form a
lattice. The *simple security property* forbids reading up and the
*\\*-property* forbids writing down, so information only flows upwards.
"""

from collections.abc import Iterable, Sequence
from itertools import combinations

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import SecurityLevel
from cybersecuritykit.access.utils.checks import labels

__all__ = [
    "BLP_MODES",
    "blp_allows",
    "dominates",
    "level_join",
    "level_meet",
    "security_lattice",
    "security_level",
]

BLP_MODES = ("read", "append", "write", "execute")
"""The Bell-LaPadula access modes (observe, alter, observe and alter, neither)."""


def security_level(rank: int, categories: Iterable[str] = ()) -> SecurityLevel:
    """A level of rank ``rank`` (0 lowest) in ``categories``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.security_level(2, {"NATO"})
    SecurityLevel(rank=2, categories=frozenset({'NATO'}))
    """
    _validation.integer(rank, "rank")
    return SecurityLevel(rank=rank, categories=labels(categories, "category"))


def dominates(a: SecurityLevel, b: SecurityLevel) -> bool:
    """Whether ``a`` is at or above ``b``: higher rank and every category of ``b``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.dominates(access.security_level(3), access.security_level(1, {"NATO"}))
    False
    """
    _level(a)
    _level(b)
    return a.rank >= b.rank and a.categories >= b.categories


def level_join(a: SecurityLevel, b: SecurityLevel) -> SecurityLevel:
    """The least level dominating both: maximum rank, union of categories.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.level_join(access.security_level(1, {"A"}), access.security_level(2, {"B"})).rank
    2
    """
    _level(a)
    _level(b)
    return SecurityLevel(max(a.rank, b.rank), a.categories | b.categories)


def level_meet(a: SecurityLevel, b: SecurityLevel) -> SecurityLevel:
    """The greatest level both dominate: minimum rank, shared categories.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.level_meet(access.security_level(1, {"A"}), access.security_level(2, {"B"}))
    SecurityLevel(rank=1, categories=frozenset())
    """
    _level(a)
    _level(b)
    return SecurityLevel(min(a.rank, b.rank), a.categories & b.categories)


def security_lattice(ranks: int, categories: Sequence[str]) -> tuple[SecurityLevel, ...]:
    """Every level with rank below ``ranks`` and categories from ``categories``.

    Sorted by rank, then by number of categories, so the bottom comes first
    and the top last.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> len(access.security_lattice(3, ["NATO", "NUCLEAR"]))
    12
    """
    _validation.integer(ranks, "ranks", minimum=1)
    names = sorted(labels(categories, "category"))
    subsets = [frozenset(c) for k in range(len(names) + 1) for c in combinations(names, k)]
    return tuple(SecurityLevel(r, c) for r in range(ranks) for c in subsets)


def blp_allows(subject: SecurityLevel, obj: SecurityLevel, mode: str) -> bool:
    """Whether Bell-LaPadula lets a subject at ``subject`` access ``obj`` in ``mode``.

    ``"read"`` needs the subject to dominate the object (simple security),
    ``"append"`` needs the object to dominate the subject (the \\*-property),
    ``"write"`` (read and write) needs both, and ``"execute"`` neither.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> high, low = access.security_level(2), access.security_level(0)
    >>> access.blp_allows(high, low, "read"), access.blp_allows(high, low, "append")
    (True, False)
    """
    if mode not in BLP_MODES:
        raise ValueError(f"mode must be one of {BLP_MODES}")
    reads = dominates(subject, obj)
    appends = dominates(obj, subject)
    return {"read": reads, "append": appends, "write": reads and appends}.get(mode, True)


def _level(value: SecurityLevel) -> None:
    if not isinstance(value, SecurityLevel):
        raise TypeError(f"levels must be SecurityLevel, not {type(value).__name__}")
