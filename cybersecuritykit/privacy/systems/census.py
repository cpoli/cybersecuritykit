"""Reconstructing a census block from its published tables (2018).

S. Garfinkel, J. M. Abowd and C. Martindale, "Understanding database
reconstruction attacks on public data", *ACM Queue* 16(5) (2018), reprinted
in *Communications of the ACM* 62(3), 46-53 (2019). The US Census Bureau
re-ran its own 2010 tabulations as constraints and recovered the exact
age, sex, race and ethnicity of 46% of the population. Their worked example
is a fictional block of seven people whose published count, median age and
mean age per group pin down every resident; this toy reproduces it by
exhaustive search with pruning instead of a SAT solver. The bureau's answer
was to protect the 2020 census with differential privacy.

Every table here is a statistic per group (total, each sex, each race and
each sex-race pair): the count, the median age and the mean age. Ages are integers;
the median of an even count is the mean of the two middle ages.
"""

import itertools
from collections.abc import Iterator, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.privacy.core.base import (
    CensusReconstruction,
    CensusStat,
    CensusTables,
    Resident,
)

__all__ = ["CENSUS_GROUPS", "census_reconstruct", "census_tables"]

CENSUS_GROUPS = ("total", "F", "M", "A", "B", "FA", "FB", "MA", "MB")
"""tuple[str, ...]: The published groups: everyone, each sex, each race, and each sex-race pair."""


def _median(ages: Sequence[int]) -> float:
    s = sorted(ages)
    c = len(s)
    if c % 2:
        return float(s[c // 2])
    return (s[c // 2 - 1] + s[c // 2]) / 2


def _stat(group: str, ages: Sequence[int]) -> CensusStat:
    if not ages:
        return CensusStat(group, 0, None, None)
    return CensusStat(group, len(ages), _median(ages), sum(ages) / len(ages))


def census_tables(residents: Sequence[Resident]) -> CensusTables:
    """Publish count, median age and mean age for each of :data:`CENSUS_GROUPS`.

    Parameters
    ----------
    residents : sequence of Resident
        The block, at least one resident with sex ``"F"`` or ``"M"`` and
        race ``"A"`` or ``"B"``.

    Returns
    -------
    CensusTables

    Raises
    ------
    ValueError
        An empty block, an unknown sex or race, or a negative age.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> block = [privacy.Resident(30, "F", "A"), privacy.Resident(50, "M", "B")]
    >>> privacy.census_tables(block).stats[0]
    CensusStat(group='total', count=2, median=40.0, mean=40.0)
    """
    if not residents:
        raise ValueError("residents must not be empty")
    for r in residents:
        _validation.integer(r.age, "age")
        if r.sex not in ("F", "M") or r.race not in ("A", "B"):
            raise ValueError("sex must be F or M and race A or B")
    members = {
        "total": [r.age for r in residents],
        "F": [r.age for r in residents if r.sex == "F"],
        "M": [r.age for r in residents if r.sex == "M"],
        "A": [r.age for r in residents if r.race == "A"],
        "B": [r.age for r in residents if r.race == "B"],
    }
    for sex, race in itertools.product("FM", "AB"):
        members[sex + race] = [r.age for r in residents if r.sex == sex and r.race == race]
    return CensusTables(tuple(_stat(g, members[g]) for g in CENSUS_GROUPS))


def _sequences(stat: CensusStat, max_age: int) -> Iterator[tuple[int, ...]]:
    """Nondecreasing age lists matching a group's count, median and sum."""
    c = stat.count
    if c == 0:
        yield ()
        return
    assert stat.median is not None and stat.mean is not None
    total = round(stat.mean * c)
    twice_median = round(2 * stat.median)

    def extend(prefix: tuple[int, ...], left: int) -> Iterator[tuple[int, ...]]:
        i = len(prefix)
        if i == c:
            # The bounds below force the last age to equal what is left.
            yield prefix
            return
        lo = prefix[-1] if prefix else 0
        if c % 2 and i == c // 2:
            choices: Sequence[int] = [twice_median // 2] if twice_median % 2 == 0 else []
        elif c % 2 == 0 and i == c // 2:
            choices = [twice_median - prefix[-1]]
        else:
            choices = range(lo, max_age + 1)
        rest = c - i - 1
        for a in choices:
            if a < lo or a > max_age or a * (rest + 1) > left:
                continue
            if left - a > rest * max_age:
                continue
            yield from extend((*prefix, a), left - a)

    yield from extend((), total)


def census_reconstruct(
    tables: CensusTables, max_age: int = 100, limit: int = 1000
) -> CensusReconstruction:
    """Find every block consistent with the published ``tables``.

    For each sex, the search enumerates the age lists of its two sex-race
    rows (pruned by count, median and sum), keeps the unions that match the
    sex's row, then keeps the female-male combinations that reproduce every
    table.

    Parameters
    ----------
    tables : CensusTables
        Published statistics for all of :data:`CENSUS_GROUPS`.
    max_age : int, optional
        Largest age considered, at least 1.
    limit : int, optional
        Stop after this many distinct solutions, at least 1.

    Returns
    -------
    CensusReconstruction

    Raises
    ------
    ValueError
        A group missing from ``tables``, or a bad bound.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> block = [privacy.Resident(30, "F", "A"), privacy.Resident(50, "M", "B")]
    >>> privacy.census_reconstruct(privacy.census_tables(block), max_age=90).solutions
    ((Resident(age=30, sex='F', race='A'), Resident(age=50, sex='M', race='B')),)
    """
    _validation.integer(max_age, "max_age", minimum=1)
    _validation.integer(limit, "limit", minimum=1)
    rows = {s.group: s for s in tables.stats}
    if set(rows) != set(CENSUS_GROUPS):
        raise ValueError(f"tables must publish every group of {CENSUS_GROUPS}")
    solutions: list[tuple[Resident, ...]] = []
    splits = {sex: _splits(sex, rows, max_age) for sex in "FM"}
    for female, male in itertools.product(splits["F"], splits["M"]):
        block = tuple(sorted(female + male))
        if census_tables(block) != tables:
            continue
        solutions.append(block)
        if len(solutions) == limit:
            return CensusReconstruction(tuple(solutions), True)
    return CensusReconstruction(tuple(solutions), False)


def _splits(sex: str, rows: dict[str, CensusStat], max_age: int) -> list[tuple[Resident, ...]]:
    """Residents of one sex whose two race rows match, as sorted tuples."""
    return [
        tuple(
            sorted(
                [Resident(a, sex, "A") for a in ages_a] + [Resident(a, sex, "B") for a in ages_b]
            )
        )
        for ages_a in _sequences(rows[sex + "A"], max_age)
        for ages_b in _sequences(rows[sex + "B"], max_age)
        if _stat(sex, [*ages_a, *ages_b]) == rows[sex]
    ]
