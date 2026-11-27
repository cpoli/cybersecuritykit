"""The slide attack on ciphers whose rounds are all the same (1999).

A. Biryukov and D. Wagner, "Slide attacks", *Fast Software Encryption
(FSE 1999)*, LNCS 1636, 245-259. If every round is the same keyed map
:math:`f`, then :math:`E = f^r` and a *slid pair* :math:`P' = f(P)` also
satisfies :math:`C' = f(C)`, whatever :math:`r` is. For a Feistel round
:math:`f(L, R) = (R, L \\oplus F(R, K))` a slid pair shows itself through

.. math::

    P'_L = P_R, \\qquad C'_L = C_R,

and then :math:`F(P_R, K) = P_L \\oplus P'_R` gives the key. Among
:math:`N` random known plaintexts about :math:`N^2 / 2^{2h}` pairs slide,
so :math:`2^h` texts, the birthday bound on a :math:`2h`-bit block, suffice,
independently of the number of rounds. Adding more rounds does not help;
only round keys that differ from round to round do.
"""

import random
from collections import Counter, defaultdict
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import SlideAttackResult
from cybersecuritykit.symmetric.systems.feistel import (
    check_half_bits,
    feistel_round_function,
    feistel_round_key,
)

__all__ = ["slide_attack"]


def slide_attack(
    encrypt: Callable[[int], int],
    half_bits: int = 8,
    known_plaintexts: int = 1024,
    seed: int = DEFAULT_SEED,
) -> SlideAttackResult:
    """Recover the repeated round key of the toy Feistel cipher from known plaintexts.

    Parameters
    ----------
    encrypt : callable
        The victim: a :math:`2h`-bit Feistel cipher using
        :func:`~cybersecuritykit.symmetric.systems.feistel.feistel_round_function` with one
        key in every round, and any number of rounds.
    half_bits : int, optional
        Half-block width :math:`h`.
    known_plaintexts : int, optional
        Distinct random plaintexts to encrypt, at least 2.
    seed : int, optional
        Seed of the plaintexts.

    Returns
    -------
    SlideAttackResult
        ``key`` is ``None`` when no slid pair survives the checks.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> keys = (0xA7,) * 20
    >>> result = symmetric.slide_attack(lambda p: symmetric.feistel_encrypt(p, keys, 8), 8)
    >>> hex(result.key)
    '0xa7'
    """
    check_half_bits(half_bits)
    _validation.integer(known_plaintexts, "known_plaintexts", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    count = min(known_plaintexts, 1 << (2 * half_bits))
    mask = (1 << half_bits) - 1
    texts = [(p, encrypt(p)) for p in rng.sample(range(1 << (2 * half_bits)), count)]
    # Index every text as a possible P' by (P'_L, C'_L).
    index: defaultdict[tuple[int, int], list[tuple[int, int]]] = defaultdict(list)
    for p, c in texts:
        index[(p >> half_bits, c >> half_bits)].append((p, c))
    votes: Counter[int] = Counter()
    for p, c in texts:
        for q, d in index.get((p & mask, c & mask), ()):
            key = feistel_round_key(p & mask, (p >> half_bits) ^ (q & mask), half_bits)
            if feistel_round_function(c & mask, key, half_bits) == (c >> half_bits) ^ (d & mask):
                votes[key] += 1
    slid = sum(votes.values())
    best = votes.most_common(1)[0][0] if votes else None
    return SlideAttackResult(best, slid, count)
