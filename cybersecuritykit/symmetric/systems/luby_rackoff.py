"""Luby and Rackoff: how many Feistel rounds make a pseudorandom permutation (1988).

M. Luby and C. Rackoff, "How to construct pseudorandom permutations from
pseudorandom functions", *SIAM Journal on Computing* 17(2), 373-386 (1988),
proved that three Feistel rounds with independent random round functions
are indistinguishable from a random permutation under chosen-plaintext
queries, and four rounds also under chosen-ciphertext queries. With fewer
rounds a two-query distinguisher works: send :math:`(L, R)` and
:math:`(L', R)`. After one round the right halves of the outputs differ by
:math:`L \\oplus L'`, after two rounds the left halves do,

.. math::

    \\Psi^2(L, R)_{\\text{left}} = L \\oplus F_1(R),

while for a random permutation either coincidence has probability about
:math:`2 \\cdot 2^{-h}`. With three rounds the difference passes through
:math:`F_2` and is lost.

The round functions here are truly random, sampled lazily from a seeded
generator, as in the theorem; :mod:`~cybersecuritykit.symmetric.systems.feistel`
has the keyed toy round function.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import LubyRackoffResult
from cybersecuritykit.symmetric.systems.feistel import check_half_bits

__all__ = ["luby_rackoff_distinguisher"]


def luby_rackoff_distinguisher(
    rounds: int,
    half_bits: int = 8,
    trials: int = 200,
    seed: int = DEFAULT_SEED,
) -> LubyRackoffResult:
    """Run the two-query distinguisher against Feistel and against a random permutation.

    Each trial draws fresh random round functions (or a fresh random
    permutation), queries :math:`(L, R)` and :math:`(L', R)` with
    :math:`L \\ne L'`, and accepts if either output half differs by
    :math:`L \\oplus L'`.

    Parameters
    ----------
    rounds : int
        Number of Feistel rounds, at least 1.
    half_bits : int, optional
        Half-block width :math:`h`, a multiple of 4 from 4 to 32.
    trials : int, optional
        Independent trials per world, at least 1.
    seed : int, optional
        Seed of the round functions and the queries.

    Returns
    -------
    LubyRackoffResult

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.luby_rackoff_distinguisher(2, trials=100).advantage > 0.9
    True
    """
    _validation.integer(rounds, "rounds", minimum=1)
    check_half_bits(half_bits)
    _validation.integer(trials, "trials", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    mask = (1 << half_bits) - 1

    def accepts(out1: int, out2: int, delta: int) -> bool:
        diff = out1 ^ out2
        return diff >> half_bits == delta or diff & mask == delta

    feistel_hits = random_hits = 0
    for _ in range(trials):
        right = rng.getrandbits(half_bits)
        l1 = rng.getrandbits(half_bits)
        l2 = l1 ^ rng.randrange(1, mask + 1)
        functions: list[dict[int, int]] = [{} for _ in range(rounds)]

        def feistel(left: int, r: int, functions: list[dict[int, int]] = functions) -> int:
            for table in functions:
                if r not in table:
                    table[r] = rng.getrandbits(half_bits)
                left, r = r, left ^ table[r]
            return (left << half_bits) | r

        c1, c2 = feistel(l1, right), feistel(l2, right)
        feistel_hits += accepts(c1, c2, l1 ^ l2)
        # A random permutation on distinct inputs: two distinct random outputs.
        p1 = rng.getrandbits(2 * half_bits)
        p2 = p1 ^ rng.randrange(1, 1 << (2 * half_bits))
        random_hits += accepts(p1, p2, l1 ^ l2)
    advantage = (feistel_hits - random_hits) / trials
    return LubyRackoffResult(rounds, half_bits, trials, feistel_hits, random_hits, advantage)
