"""Re-identification by linkage on quasi-identifiers (Sweeney, 2000).

L. Sweeney, "Simple demographics often identify people uniquely", Carnegie
Mellon University, Data Privacy Working Paper 3 (2000). Sweeney estimated
from the 1990 census that 87% of the United States population was unique on
the triple (five-digit ZIP code, sex, date of birth), and showed it by
joining a "de-identified" hospital discharge release with a voter roll that
carried names next to the same three fields. A record is re-identified when
its quasi-identifier value matches exactly one voter.
"""

from collections import Counter, defaultdict
from collections.abc import Sequence

from cybersecuritykit.privacy.core.base import LinkageResult, Person, Uniqueness

__all__ = ["QUASI_IDENTIFIERS", "linkage_attack", "uniqueness"]

QUASI_IDENTIFIERS = ("zip_code", "sex", "birth_date")
"""tuple[str, ...]: Sweeney's quasi-identifier: ZIP code, sex and date of birth."""

_ALLOWED = frozenset({"zip_code", "sex", "birth_date", "age"})


def _key(p: Person, quasi: tuple[str, ...]) -> tuple[object, ...]:
    return tuple(getattr(p, a) for a in quasi)


def _quasi(quasi: Sequence[str]) -> tuple[str, ...]:
    q = tuple(quasi)
    if not q or not set(q) <= _ALLOWED:
        raise ValueError(f"quasi must be a non-empty subset of {sorted(_ALLOWED)}")
    return q


def uniqueness(people: Sequence[Person], quasi: Sequence[str] = QUASI_IDENTIFIERS) -> Uniqueness:
    """Measure how many people are alone in their quasi-identifier class.

    Parameters
    ----------
    people : sequence of Person
        At least one person.
    quasi : sequence of str, optional
        Attributes forming the quasi-identifier, from ``zip_code``, ``sex``,
        ``birth_date`` and ``age``.

    Returns
    -------
    Uniqueness

    Raises
    ------
    ValueError
        No people, or an empty or unknown quasi-identifier.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(500, seed=1)
    >>> coarse = privacy.uniqueness(people, ["zip_code", "sex"])
    >>> privacy.uniqueness(people).fraction > coarse.fraction
    True
    """
    q = _quasi(quasi)
    if not people:
        raise ValueError("people must not be empty")
    counts = Counter(_key(p, q) for p in people)
    unique = sum(1 for p in people if counts[_key(p, q)] == 1)
    return Uniqueness(q, len(people), unique, unique / len(people), tuple(sorted(counts.values())))


def linkage_attack(
    release: Sequence[Person],
    voters: Sequence[Person],
    quasi: Sequence[str] = QUASI_IDENTIFIERS,
) -> LinkageResult:
    """Join a de-identified ``release`` to a named voter roll on ``quasi``.

    The attacker reads only the quasi-identifier and the condition of each
    released record; the hidden ``name`` is used afterwards to score whether
    each link is correct.

    Parameters
    ----------
    release : sequence of Person
        Released medical records (names treated as removed).
    voters : sequence of Person
        The named voter roll, at least one voter (conditions ignored).
    quasi : sequence of str, optional
        Attributes to join on.

    Returns
    -------
    LinkageResult

    Raises
    ------
    ValueError
        An empty voter roll or a bad quasi-identifier.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(400, seed=2)
    >>> result = privacy.linkage_attack(people, people[::2])
    >>> result.correct <= result.linked <= result.released
    True
    """
    q = _quasi(quasi)
    if not voters:
        raise ValueError("voters must not be empty")
    roll: defaultdict[tuple[object, ...], list[str]] = defaultdict(list)
    for v in voters:
        roll[_key(v, q)].append(v.name)
    links = []
    correct = 0
    for record in release:
        names = roll.get(_key(record, q), [])
        if len(names) == 1:
            links.append((names[0], record.condition))
            correct += names[0] == record.name
    return LinkageResult(q, len(release), len(links), correct, tuple(links))
