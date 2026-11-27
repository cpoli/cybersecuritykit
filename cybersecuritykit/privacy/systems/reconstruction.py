"""Reconstruction from noisy subset sums (Dinur and Nissim, 2003).

I. Dinur and K. Nissim, "Revealing information while preserving privacy",
*Proceedings of PODS* (2003), 202-210. A database is a secret bit vector
:math:`d \\in \\{0, 1\\}^n`; a curator answers each subset-sum query
:math:`q \\subseteq [n]` with :math:`a_q = \\sum_{i \\in q} d_i + e_q`,
:math:`|e_q| \\le E`. If the attacker may ask all :math:`2^n` queries, *any*
candidate :math:`c` consistent with every answer,
:math:`|\\sum_{i \\in q} c_i - a_q| \\le E`, differs from :math:`d` in at most
:math:`4E` positions: noise of order :math:`o(n)` protects nothing. With
polynomially many random queries, noise of order :math:`o(\\sqrt n)` is
still not enough. This toy enumerates all :math:`2^n` candidates, so
:math:`n \\le 16`.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import QueryRelease, ReconstructionResult

__all__ = ["noisy_subset_sums", "reconstruction_attack"]

_MAX_BITS = 16


def _bits(bits: Sequence[int]) -> tuple[int, ...]:
    d = tuple(bits)
    for b in d:
        _validation.integer(b, "bit")
        if b > 1:
            raise ValueError("bits must be 0 or 1")
    if not 1 <= len(d) <= _MAX_BITS:
        raise ValueError(f"the toy database holds 1 to {_MAX_BITS} bits")
    return d


def _mask(bits: Sequence[int]) -> int:
    return sum(b << i for i, b in enumerate(bits))


def noisy_subset_sums(
    bits: Sequence[int], noise: int, *, count: int | None = None, seed: int = DEFAULT_SEED
) -> QueryRelease:
    """Answer subset-sum queries on ``bits`` with uniform noise in ``[-noise, noise]``.

    Parameters
    ----------
    bits : sequence of int
        The secret database, 1 to 16 bits of 0 or 1.
    noise : int
        Bound :math:`E` on the absolute noise, at least 0.
    count : int, optional
        Number of uniformly random queries; ``None`` asks all :math:`2^n`.
    seed : int, optional
        Seed of the noise and of the random queries.

    Returns
    -------
    QueryRelease
        Each query is a bit mask over the positions.

    Raises
    ------
    ValueError
        A bad database, a negative bound, or ``count`` below 1.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.noisy_subset_sums([1, 0, 1], noise=0).answers
    (0, 1, 0, 1, 1, 2, 1, 2)
    """
    d = _bits(bits)
    _validation.integer(noise, "noise")
    _validation.seed(seed)
    rng = random.Random(seed)
    n = len(d)
    if count is None:
        queries = tuple(range(2**n))
    else:
        _validation.integer(count, "count", minimum=1)
        queries = tuple(rng.randrange(2**n) for _ in range(count))
    secret = _mask(d)
    answers = tuple((q & secret).bit_count() + rng.randint(-noise, noise) for q in queries)
    return QueryRelease(queries, answers, noise)


def reconstruction_attack(
    bits: Sequence[int], noise: int, *, count: int | None = None, seed: int = DEFAULT_SEED
) -> ReconstructionResult:
    """Release noisy subset sums of ``bits`` and recover a consistent candidate.

    Candidates are tried in order of their bit mask; the first one within
    ``noise`` of every answer is returned. The true database is always
    consistent, so a candidate exists.

    Parameters
    ----------
    bits, noise, count, seed
        As in :func:`noisy_subset_sums`.

    Returns
    -------
    ReconstructionResult

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> result = privacy.reconstruction_attack([1, 0, 1, 1, 0, 1], noise=1, seed=3)
    >>> result.errors <= result.bound
    True
    """
    release = noisy_subset_sums(bits, noise, count=count, seed=seed)
    d = tuple(bits)
    n = len(d)
    pairs = tuple(zip(release.queries, release.answers, strict=True))
    found = next(
        c for c in range(2**n) if all(abs((q & c).bit_count() - a) <= noise for q, a in pairs)
    )
    candidate = tuple(found >> i & 1 for i in range(n))
    errors = sum(x != y for x, y in zip(candidate, d, strict=True))
    return ReconstructionResult(d, candidate, errors, len(pairs), noise, 4 * noise)
