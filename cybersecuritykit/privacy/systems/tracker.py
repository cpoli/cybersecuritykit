"""The tracker: defeating query-set-size control (Denning, Denning and Schwartz, 1979).

D. E. Denning, P. J. Denning and M. D. Schwartz, "The tracker: a threat to
statistical database security", *ACM Transactions on Database Systems* 4(1),
76-96 (1979). A statistical database answers sum and count queries over the
records matching a characteristic formula :math:`C`, but refuses any query
whose set is too small or too large: it answers only when
:math:`k \\le |C| \\le n - k`. A *general tracker* is any formula :math:`T`
with :math:`2k \\le |T| \\le n - 2k`; with it, every refused query is the
combination of four permitted ones,

.. math::

    q(C) = q(C \\lor T) + q(C \\lor \\lnot T) - q(T) - q(\\lnot T).
"""

from collections.abc import Callable, Sequence
from typing import TypeVar

from cybersecuritykit import _validation
from cybersecuritykit.privacy.core.base import TrackerAttack

__all__ = ["restricted_query", "tracker_attack"]

R = TypeVar("R")


def _sum(
    records: Sequence[R], predicate: Callable[[R], bool], value: Callable[[R], float] | None
) -> tuple[int, float]:
    chosen = [r for r in records if predicate(r)]
    if value is None:
        return len(chosen), float(len(chosen))
    return len(chosen), float(sum(value(r) for r in chosen))


def restricted_query(
    records: Sequence[R],
    predicate: Callable[[R], bool],
    k: int,
    value: Callable[[R], float] | None = None,
) -> float | None:
    """Answer a count or sum query under query-set-size control.

    Parameters
    ----------
    records : sequence
        The database, at least one record.
    predicate : callable
        Characteristic formula :math:`C`: selects the query set.
    k : int
        Size threshold, at least 1. The query is answered only when
        :math:`k \\le |C| \\le n - k`.
    value : callable, optional
        Attribute to sum; ``None`` counts the records.

    Returns
    -------
    float or None
        The answer, or ``None`` if the database refuses.

    Raises
    ------
    ValueError
        ``k`` below 1 or an empty database.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.restricted_query(range(10), lambda r: r < 4, k=2)
    4.0
    >>> privacy.restricted_query(range(10), lambda r: r == 3, k=2) is None
    True
    """
    _validation.integer(k, "k", minimum=1)
    if not records:
        raise ValueError("records must not be empty")
    size, answer = _sum(records, predicate, value)
    if k <= size <= len(records) - k:
        return answer
    return None


def tracker_attack(
    records: Sequence[R],
    target: Callable[[R], bool],
    tracker: Callable[[R], bool],
    k: int,
    value: Callable[[R], float] | None = None,
) -> TrackerAttack:
    """Answer the refused query for ``target`` through a general tracker.

    Parameters
    ----------
    records : sequence
        The database.
    target : callable
        Formula :math:`C` the attacker wants answered, typically one person.
    tracker : callable
        Formula :math:`T` with :math:`2k \\le |T| \\le n - 2k`.
    k : int
        The database's size threshold.
    value : callable, optional
        Attribute to sum; ``None`` counts.

    Returns
    -------
    TrackerAttack

    Raises
    ------
    ValueError
        One of the four tracker queries is refused: ``tracker`` is not a
        general tracker for this ``k``.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> attack = privacy.tracker_attack(
    ...     range(10), lambda r: r == 3, lambda r: r % 2 == 0, k=2, value=float
    ... )
    >>> attack.direct is None, attack.answer
    (True, 3.0)
    """
    direct = restricted_query(records, target, k, value)
    _, truth = _sum(records, target, value)
    if direct is not None:
        return TrackerAttack(direct, direct, truth, ())
    queries = (
        restricted_query(records, lambda r: target(r) or tracker(r), k, value),
        restricted_query(records, lambda r: target(r) or not tracker(r), k, value),
        restricted_query(records, tracker, k, value),
        restricted_query(records, lambda r: not tracker(r), k, value),
    )
    answers = tuple(q for q in queries if q is not None)
    if len(answers) < 4:
        raise ValueError("a query was refused: the tracker is not a general tracker for this k")
    answer = answers[0] + answers[1] - answers[2] - answers[3]
    return TrackerAttack(None, answer, truth, answers)
