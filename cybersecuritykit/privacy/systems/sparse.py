r"""De-anonymizing a sparse ratings release (Narayanan and Shmatikov, 2008).

A. Narayanan and V. Shmatikov, "Robust de-anonymization of large sparse
datasets", *IEEE Symposium on Security and Privacy* (2008), 111-125. Netflix
released 100 million "anonymized" ratings; the authors showed that a handful
of approximately known ratings and dates, such as those on a public movie
site, single out a subscriber's record. Sparse records are almost all far
apart, so a few points of overlap suffice, and rare items carry most of the
weight.

The attack here is the paper's *Scoreboard-RH*: each record ``r`` scores

.. math:: S(\mathrm{aux}, r) = \sum_{i \in \mathrm{aux}} w(i)\,\mathrm{sim}(\mathrm{aux}_i, r_i),
          \qquad w(i) = \frac{1}{\log(1 + |\mathrm{supp}(i)|)},

where :math:`|\mathrm{supp}(i)|` counts the records that rated item ``i``.
The teaching version uses a 0/1 similarity (both stars and date within a
tolerance) instead of the paper's exponential one. A match is declared only
when the best score stands out from the second best by ``phi`` standard
deviations (the *eccentricity*), so the attack can say "no one".

The ratings are synthetic: Zipf-popular items, uniform stars and days.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import Rating, RatingsDataset, SparseMatch

__all__ = ["auxiliary_information", "item_support", "sparse_deanonymize", "synthetic_ratings"]

_DAYS = 365


def synthetic_ratings(
    users: int, items: int, seed: int = DEFAULT_SEED, *, ratings_per_user: int = 20
) -> RatingsDataset:
    """Generate a sparse ratings release with a long tail of rare items.

    Item ``i`` is chosen with weight :math:`1/(i + 1)`, so item 0 is the
    blockbuster and the last items are obscure.

    Parameters
    ----------
    users : int
        Number of records, at least 2.
    items : int
        Catalogue size, at least 1.
    seed : int
    ratings_per_user : int
        Distinct items each user rates, between 1 and ``items``.

    Returns
    -------
    RatingsDataset

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.synthetic_ratings(10, 30, seed=1, ratings_per_user=5)
    >>> len(data.records), len(data.records[0])
    (10, 5)
    """
    _validation.integer(users, "users", minimum=2)
    _validation.integer(items, "items", minimum=1)
    _validation.integer(ratings_per_user, "ratings_per_user", minimum=1)
    _validation.seed(seed)
    if ratings_per_user > items:
        raise ValueError("ratings_per_user must not exceed items")
    rng = random.Random(seed)
    weights = [1.0 / (i + 1) for i in range(items)]
    records = []
    for _ in range(users):
        chosen: set[int] = set()
        while len(chosen) < ratings_per_user:
            chosen.add(rng.choices(range(items), weights)[0])
        records.append(
            tuple(Rating(i, rng.randint(1, 5), rng.randrange(_DAYS)) for i in sorted(chosen))
        )
    return RatingsDataset(tuple(records), items)


def item_support(dataset: RatingsDataset) -> tuple[int, ...]:
    """Count the records that rated each item.

    Parameters
    ----------
    dataset : RatingsDataset

    Returns
    -------
    tuple of int
        Entry ``i`` is :math:`|\\mathrm{supp}(i)|`.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.synthetic_ratings(10, 30, seed=1, ratings_per_user=5)
    >>> sum(privacy.item_support(data))
    50
    """
    support = [0] * dataset.items
    for record in dataset.records:
        for rating in record:
            support[rating.item] += 1
    return tuple(support)


def auxiliary_information(
    dataset: RatingsDataset,
    user: int,
    count: int,
    seed: int = DEFAULT_SEED,
    *,
    star_error: int = 1,
    day_error: int = 14,
) -> tuple[Rating, ...]:
    """Draw what an adversary might know about ``user``: a few noisy ratings.

    Parameters
    ----------
    dataset : RatingsDataset
    user : int
        Record index.
    count : int
        Ratings known, between 1 and the record's length.
    seed : int
    star_error : int
        Stars are off by at most this much (clipped to 1-5).
    day_error : int
        Dates are off by at most this many days (clipped to the year).

    Returns
    -------
    tuple of Rating

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.synthetic_ratings(10, 30, seed=1, ratings_per_user=5)
    >>> len(privacy.auxiliary_information(data, 0, 3, seed=2))
    3
    """
    _validation.integer(user, "user")
    _validation.integer(count, "count", minimum=1)
    _validation.integer(star_error, "star_error")
    _validation.integer(day_error, "day_error")
    _validation.seed(seed)
    if user >= len(dataset.records):
        raise ValueError("user is not in the dataset")
    record = dataset.records[user]
    if count > len(record):
        raise ValueError("count exceeds the user's number of ratings")
    rng = random.Random(seed)
    known = rng.sample(record, count)
    return tuple(
        Rating(
            r.item,
            min(5, max(1, r.stars + rng.randint(-star_error, star_error))),
            min(_DAYS - 1, max(0, r.day + rng.randint(-day_error, day_error))),
        )
        for r in known
    )


def sparse_deanonymize(
    dataset: RatingsDataset,
    aux: Sequence[Rating],
    *,
    phi: float = 1.5,
    star_tolerance: int = 1,
    day_tolerance: int = 14,
) -> SparseMatch:
    """Score every record against auxiliary ratings and pick an eccentric best.

    Parameters
    ----------
    dataset : RatingsDataset
    aux : sequence of Rating
        What the adversary knows, at least one rating.
    phi : float
        Eccentricity needed to declare a match, positive.
    star_tolerance, day_tolerance : int
        A record's rating is similar when both stars and day are this close.

    Returns
    -------
    SparseMatch

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.synthetic_ratings(200, 300, seed=1)
    >>> aux = privacy.auxiliary_information(data, 42, 6, seed=2)
    >>> privacy.sparse_deanonymize(data, aux).match
    42
    """
    _validation.positive(phi, "phi")
    _validation.integer(star_tolerance, "star_tolerance")
    _validation.integer(day_tolerance, "day_tolerance")
    if not aux:
        raise ValueError("aux must hold at least one rating")
    if any(not 0 <= a.item < dataset.items for a in aux):
        raise ValueError("aux rates an item outside the catalogue")
    support = item_support(dataset)
    scores = []
    for record in dataset.records:
        rated = {r.item: r for r in record}
        score = 0.0
        for a in aux:
            r = rated.get(a.item)
            if (
                r is not None
                and abs(r.stars - a.stars) <= star_tolerance
                and abs(r.day - a.day) <= day_tolerance
            ):
                score += 1.0 / math.log(1 + support[a.item])
        scores.append(score)
    mean = sum(scores) / len(scores)
    spread = math.sqrt(sum((s - mean) ** 2 for s in scores) / len(scores))
    ranked = sorted(scores, reverse=True)
    eccentricity = (ranked[0] - ranked[1]) / spread if spread > 0 else 0.0
    match = scores.index(ranked[0]) if eccentricity >= phi else None
    return SparseMatch(tuple(scores), eccentricity, phi, match)
