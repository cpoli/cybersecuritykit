"""k-anonymity, l-diversity and t-closeness on generalization hierarchies.

* L. Sweeney, "k-anonymity: a model for protecting privacy", *International
  Journal of Uncertainty, Fuzziness and Knowledge-Based Systems* 10(5),
  557-570 (2002), and P. Samarati, "Protecting respondents' identities in
  microdata release", *IEEE TKDE* 13(6), 1010-1027 (2001): generalize each
  quasi-identifier up a value hierarchy, and suppress a few outliers, until
  every record shares its generalized quasi-identifier with at least
  :math:`k - 1` others. Samarati's search returns a node of minimal height in
  the lattice of generalization levels.
* A. Machanavajjhala, J. Gehrke, D. Kifer and M. Venkitasubramaniam,
  "l-diversity: privacy beyond k-anonymity", *ICDE* (2006): a class whose
  records all share one diagnosis discloses it (the homogeneity attack), so
  each class must hold at least :math:`l` well-represented sensitive values.
* N. Li, T. Li and S. Venkatasubramanian, "t-closeness: privacy beyond
  k-anonymity and l-diversity", *ICDE* (2007): a class's distribution of
  sensitive values must lie within earth mover's distance :math:`t` of the
  whole table's.

The hierarchies are ZIP code (levels 0-5: mask the last digits with ``*``),
age (levels 0-4: exact, 5-, 10- and 20-year bands, ``*``) and sex (levels 0-1).
"""

import math
from collections import Counter, defaultdict
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.privacy.core.base import (
    AnonymizedTable,
    DisclosureResult,
    EquivalenceClass,
    GeneralizedRecord,
    Person,
)

__all__ = [
    "MAX_LEVELS",
    "entropy_l_diversity",
    "equivalence_classes",
    "generalize",
    "homogeneity_attack",
    "k_anonymity",
    "k_anonymize",
    "l_diversity",
    "t_closeness",
]

MAX_LEVELS = (5, 4, 1)
"""tuple[int, int, int]: Top level of the ZIP code, age and sex hierarchies."""

_BANDS = (1, 5, 10, 20)


def _levels(levels: Sequence[int]) -> tuple[int, int, int]:
    lv = tuple(levels)
    if len(lv) != 3:
        raise ValueError("levels must give (zip, age, sex) levels")
    for value, top, name in zip(lv, MAX_LEVELS, ("zip", "age", "sex"), strict=True):
        _validation.integer(value, f"{name} level")
        if value > top:
            raise ValueError(f"{name} level must be at most {top}")
    return lv[0], lv[1], lv[2]


def _age(age: int, level: int) -> str:
    if level == 0:
        return str(age)
    if level == len(_BANDS):
        return "*"
    width = _BANDS[level]
    low = age // width * width
    return f"{low}-{low + width - 1}"


def _record(p: Person, levels: tuple[int, int, int]) -> GeneralizedRecord:
    z, a, s = levels
    zip_code = p.zip_code[: 5 - z] + "*" * z
    return GeneralizedRecord(zip_code, _age(p.age, a), "*" if s else p.sex, p.condition)


def generalize(people: Sequence[Person], levels: Sequence[int]) -> AnonymizedTable:
    """Generalize every quasi-identifier of ``people`` to ``levels``.

    Parameters
    ----------
    people : sequence of Person
        The private table.
    levels : sequence of int
        ``(zip, age, sex)`` levels, at most :data:`MAX_LEVELS`.

    Returns
    -------
    AnonymizedTable
        Nothing suppressed.

    Raises
    ------
    ValueError
        Levels of the wrong length or above the hierarchy.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> p = privacy.Person("Person 0001", "13053", "F", "1971-05-02", 28, "flu")
    >>> privacy.generalize([p], (3, 2, 1)).records[0]
    GeneralizedRecord(zip_code='13***', age='20-29', sex='*', condition='flu')
    """
    lv = _levels(levels)
    return AnonymizedTable(tuple(_record(p, lv) for p in people), lv, 0)


def _groups(records: Sequence[GeneralizedRecord]) -> dict[tuple[str, str, str], list[str]]:
    groups: defaultdict[tuple[str, str, str], list[str]] = defaultdict(list)
    for r in records:
        groups[(r.zip_code, r.age, r.sex)].append(r.condition)
    return groups


def equivalence_classes(table: AnonymizedTable) -> tuple[EquivalenceClass, ...]:
    """Group the table's records by generalized quasi-identifier, sorted.

    Parameters
    ----------
    table : AnonymizedTable

    Returns
    -------
    tuple of EquivalenceClass

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(30, seed=1)
    >>> len(privacy.equivalence_classes(privacy.generalize(people, (5, 4, 1))))
    1
    """
    groups = _groups(table.records)
    return tuple(EquivalenceClass(*key, tuple(groups[key])) for key in sorted(groups))


def _classes(table: AnonymizedTable) -> tuple[EquivalenceClass, ...]:
    classes = equivalence_classes(table)
    if not classes:
        raise ValueError("the table has no records")
    return classes


def k_anonymity(table: AnonymizedTable) -> int:
    """Size of the smallest equivalence class: the table is k-anonymous for this k.

    Raises
    ------
    ValueError
        An empty table.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(30, seed=1)
    >>> privacy.k_anonymity(privacy.generalize(people, (5, 4, 1)))
    30
    """
    return min(len(c.conditions) for c in _classes(table))


def l_diversity(table: AnonymizedTable) -> int:
    """Fewest distinct sensitive values in any class (distinct l-diversity).

    Raises
    ------
    ValueError
        An empty table.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(30, seed=1)
    >>> privacy.l_diversity(privacy.generalize(people, (0, 0, 0)))
    1
    """
    return min(len(set(c.conditions)) for c in _classes(table))


def _entropy(values: Sequence[str]) -> float:
    n = len(values)
    return -sum(c / n * math.log(c / n) for c in Counter(values).values())


def entropy_l_diversity(table: AnonymizedTable) -> float:
    r"""Smallest :math:`\exp(H)` over the classes, :math:`H` the entropy of the sensitive values.

    A table is entropy :math:`l`-diverse when this is at least :math:`l`.

    Raises
    ------
    ValueError
        An empty table.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(30, seed=1)
    >>> privacy.entropy_l_diversity(privacy.generalize(people, (0, 0, 0)))
    1.0
    """
    return min(math.exp(_entropy(c.conditions)) for c in _classes(table))


def _distance(p: Counter[str], q: Counter[str], order: tuple[str, ...] | None) -> float:
    np_, nq = sum(p.values()), sum(q.values())
    if order is None:
        return sum(abs(p[v] / np_ - q[v] / nq) for v in q) / 2
    running = 0.0
    total = 0.0
    for v in order:
        running += p[v] / np_ - q[v] / nq
        total += abs(running)
    return total / (len(order) - 1)


def t_closeness(table: AnonymizedTable, order: Sequence[str] | None = None) -> float:
    r"""Largest earth mover's distance from a class's sensitive distribution to the table's.

    With ``order=None`` all values are equally far apart and the distance is
    :math:`\tfrac12 \sum_i |p_i - q_i|`; with an ``order`` of the values it is
    the ordered distance :math:`\frac{1}{m-1}\sum_i |\sum_{j \le i}(p_j - q_j)|`.

    Parameters
    ----------
    table : AnonymizedTable
    order : sequence of str, optional
        Every sensitive value of the table, once each, in ground order.

    Returns
    -------
    float

    Raises
    ------
    ValueError
        An empty table, or an ``order`` that repeats or misses a value.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(30, seed=1)
    >>> privacy.t_closeness(privacy.generalize(people, (5, 4, 1)))
    0.0
    """
    classes = _classes(table)
    whole = Counter(r.condition for r in table.records)
    ground = None
    if order is not None:
        ground = tuple(order)
        if len(set(ground)) != len(ground) or not set(whole) <= set(ground) or len(ground) < 2:
            raise ValueError("order must list every sensitive value exactly once")
    return max(_distance(Counter(c.conditions), whole, ground) for c in classes)


def k_anonymize(
    people: Sequence[Person],
    k: int,
    *,
    l: int = 1,  # noqa: E741
    t: float | None = None,
    order: Sequence[str] | None = None,
    max_suppressed: int = 0,
) -> AnonymizedTable:
    """Samarati's minimal generalization with suppression.

    Walk the lattice of ``(zip, age, sex)`` levels by height, then
    lexicographically. At each node, suppress the records whose class is
    smaller than ``k``; return the first node that needs at most
    ``max_suppressed`` suppressions and whose remaining table is distinct
    ``l``-diverse and, if ``t`` is given, ``t``-close.

    Parameters
    ----------
    people : sequence of Person
        The private table, at least one person.
    k : int
        Minimum class size, at least 1.
    l : int, optional
        Minimum distinct sensitive values per class.
    t : float, optional
        Maximum earth mover's distance, in [0, 1].
    order : sequence of str, optional
        Ground order for ``t``; see :func:`t_closeness`.
    max_suppressed : int, optional
        Records that may be dropped.

    Returns
    -------
    AnonymizedTable

    Raises
    ------
    ValueError
        No node of the lattice satisfies the constraints, or a bad argument.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(100, seed=1)
    >>> table = privacy.k_anonymize(people, 5)
    >>> privacy.k_anonymity(table) >= 5
    True
    """
    _validation.integer(k, "k", minimum=1)
    _validation.integer(l, "l", minimum=1)
    _validation.integer(max_suppressed, "max_suppressed")
    if t is not None:
        _validation.probability(t, "t")
    if not people:
        raise ValueError("people must not be empty")
    nodes = sorted(
        ((z, a, s) for z in range(6) for a in range(5) for s in range(2)),
        key=lambda node: (sum(node), node),
    )
    for node in nodes:
        records = [_record(p, node) for p in people]
        groups = _groups(records)
        kept = tuple(
            r for r in records if len(groups[(r.zip_code, r.age, r.sex)]) >= k
        )
        suppressed = len(records) - len(kept)
        if suppressed > max_suppressed or not kept:
            continue
        table = AnonymizedTable(kept, node, suppressed)
        if l_diversity(table) < l:
            continue
        if t is not None and t_closeness(table, order) > t:
            continue
        return table
    raise ValueError("no generalization satisfies these constraints")


def homogeneity_attack(
    table: AnonymizedTable, person: Person, exclude: Sequence[str] = ()
) -> DisclosureResult:
    """Find ``person``'s class in a release and read off its sensitive values.

    The attacker knows the person's quasi-identifier, and optionally
    background knowledge ``exclude`` ruling out some diagnoses
    (Machanavajjhala et al., 2006).

    Parameters
    ----------
    table : AnonymizedTable
        The release.
    person : Person
        The target; only the quasi-identifier is used.
    exclude : sequence of str, optional
        Conditions the attacker knows the target does not have.

    Returns
    -------
    DisclosureResult

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(40, seed=1)
    >>> table = privacy.generalize(people, (0, 0, 0))
    >>> privacy.homogeneity_attack(table, people[0]).disclosed == people[0].condition
    True
    """
    r = _record(person, table.levels)
    values = [
        c for c in _groups(table.records).get((r.zip_code, r.age, r.sex), []) if c not in exclude
    ]
    if not values:
        return DisclosureResult(0, (), None, 0.0)
    counts = Counter(values)
    distinct = tuple(sorted(counts))
    disclosed = distinct[0] if len(distinct) == 1 else None
    return DisclosureResult(len(values), distinct, disclosed, max(counts.values()) / len(values))
