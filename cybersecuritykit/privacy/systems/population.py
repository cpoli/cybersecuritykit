"""A synthetic, seeded population for the re-identification experiments.

Every attack in this subpackage runs against people drawn here. They have
invented names (``"Person 0001"``), invented ZIP codes and a diagnosis drawn
from a short list, so the experiments reproduce the published mechanisms
without touching real personal data. Ages are counted at 1 January
:data:`REFERENCE_YEAR`; birthdays avoid 1 January so that the age is always
``REFERENCE_YEAR - 1 - year``.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import Person

__all__ = ["CONDITIONS", "REFERENCE_YEAR", "ZIP_CODES", "synthetic_population"]

REFERENCE_YEAR = 2000
"""int: Year at whose 1 January the synthetic ages are counted."""

ZIP_CODES = ("13053", "13058", "13068", "14850", "14853", "14867")
"""tuple[str, ...]: Invented five-digit ZIP codes sharing prefixes, so generalization has an effect."""

CONDITIONS = ("asthma", "diabetes", "flu", "heart disease", "hypertension", "migraine")
"""tuple[str, ...]: The sensitive attribute's values, in the order of the ``t``-closeness ground distance."""


def synthetic_population(
    size: int,
    seed: int = DEFAULT_SEED,
    *,
    zip_codes: Sequence[str] = ZIP_CODES,
    conditions: Sequence[str] = CONDITIONS,
) -> tuple[Person, ...]:
    """Draw ``size`` invented people.

    Birth years are uniform on 1920-1985, months and days uniform on 1-12 and
    2-28, and ZIP code, sex and condition uniform on their lists.

    Parameters
    ----------
    size : int
        Number of people, at least 1.
    seed : int, optional
        Seed of the draw.
    zip_codes : sequence of str, optional
        Five-digit ZIP codes to draw from.
    conditions : sequence of str, optional
        Diagnoses to draw from.

    Returns
    -------
    tuple of Person

    Raises
    ------
    ValueError
        ``size`` below 1, an empty list, or a ZIP code that is not five digits.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> people = privacy.synthetic_population(3, seed=1)
    >>> [p.name for p in people]
    ['Person 0001', 'Person 0002', 'Person 0003']
    """
    _validation.integer(size, "size", minimum=1)
    _validation.seed(seed)
    zips = tuple(zip_codes)
    kinds = tuple(conditions)
    if not zips or not kinds:
        raise ValueError("zip_codes and conditions must not be empty")
    for z in zips:
        if len(z) != 5 or not z.isdigit():
            raise ValueError("ZIP codes must be five digits")
    rng = random.Random(seed)
    people = []
    for i in range(size):
        year = rng.randint(1920, 1985)
        month = rng.randint(1, 12)
        day = rng.randint(2, 28)
        people.append(
            Person(
                name=f"Person {i + 1:04d}",
                zip_code=rng.choice(zips),
                sex=rng.choice(("F", "M")),
                birth_date=f"{year:04d}-{month:02d}-{day:02d}",
                age=REFERENCE_YEAR - 1 - year,
                condition=rng.choice(kinds),
            )
        )
    return tuple(people)
