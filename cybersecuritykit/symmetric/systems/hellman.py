"""Hellman's cryptanalytic time-memory trade-off (1980).

M. E. Hellman, "A cryptanalytic time-memory trade-off", *IEEE Transactions
on Information Theory* 26(4), 401-406 (1980),
https://doi.org/10.1109/TIT.1980.1056220. Fix a chosen plaintext
:math:`P_0` and let :math:`f(K) = R(E_K(P_0))`, where :math:`R` reduces a
ciphertext to a key. Precompute :math:`m` chains
:math:`K_0 \\to f(K_0) \\to \\dots \\to f^t(K_0)` and store only the start and
end of each. Given :math:`C = E_K(P_0)`, iterate :math:`f` from :math:`R(C)`
until an endpoint appears, then rebuild that chain to find :math:`K`.
With :math:`r` tables, each using its own reduction to limit chain merges,

.. math::

    m t^2 \\approx N, \\qquad M = m r, \\qquad T = t r,

and :math:`r = t = m = N^{1/3}` gives :math:`T = M = N^{2/3}`.

Here the target is the 4-round Heys SPN under
:func:`~cybersecuritykit.symmetric.systems.spn.spn_key_schedule`, with keys restricted to
:math:`k \\le 16` bits so the whole trade-off fits in a second. Table
:math:`i` reduces by :math:`R_i(C) = (C \\oplus i) \\bmod 2^k`.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import HellmanResult, HellmanTables
from cybersecuritykit.symmetric.systems.spn import spn_encrypt, spn_key_schedule
from cybersecuritykit.symmetric.utils.words import check_word

__all__ = ["hellman_attack", "hellman_tables"]


def _check_key_bits(key_bits: int) -> int:
    _validation.integer(key_bits, "key_bits", minimum=1)
    if key_bits > 16:
        raise ValueError("key_bits must be between 1 and 16")
    return (1 << key_bits) - 1


def hellman_tables(
    key_bits: int = 16,
    chains: int = 64,
    chain_length: int = 64,
    tables: int = 16,
    plaintext: int = 0,
    seed: int = DEFAULT_SEED,
) -> HellmanTables:
    """Run the offline phase: build ``tables`` tables of ``chains`` chains each.

    Parameters
    ----------
    key_bits : int, optional
        Key space size :math:`k`, 1 to 16.
    chains : int, optional
        Chains per table :math:`m`.
    chain_length : int, optional
        Steps per chain :math:`t`.
    tables : int, optional
        Number of tables :math:`r`, each with its own reduction.
    plaintext : int, optional
        The 16-bit chosen plaintext :math:`P_0`.
    seed : int, optional
        Seed of the chain starting points.

    Returns
    -------
    HellmanTables

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> tables = symmetric.hellman_tables(key_bits=8, chains=8, chain_length=8, tables=4)
    >>> len(tables.tables), 0 < tables.coverage <= 1
    (4, True)
    """
    mask = _check_key_bits(key_bits)
    _validation.integer(chains, "chains", minimum=1)
    _validation.integer(chain_length, "chain_length", minimum=1)
    _validation.integer(tables, "tables", minimum=1)
    check_word(plaintext, 16, "plaintext")
    _validation.seed(seed)
    rng = random.Random(seed)
    visited: set[int] = set()
    built = []
    for i in range(tables):
        ends: dict[int, int] = {}
        for _ in range(chains):
            start = x = rng.getrandbits(key_bits)
            for _ in range(chain_length):
                visited.add(x)
                x = (spn_encrypt(plaintext, spn_key_schedule(x)) ^ i) & mask
            ends.setdefault(x, start)
        built.append(tuple(sorted(ends.items())))
    return HellmanTables(key_bits, plaintext, chain_length, tuple(built), len(visited) / (mask + 1))


def hellman_attack(tables: HellmanTables, ciphertext: int) -> HellmanResult:
    """Run the online phase: find a key with :math:`E_K(P_0) = C` in the tables.

    Parameters
    ----------
    tables : HellmanTables
        Output of :func:`hellman_tables`.
    ciphertext : int
        The 16-bit encryption of ``tables.plaintext`` under the unknown key.

    Returns
    -------
    HellmanResult
        ``key`` is ``None`` when the key is not covered by any chain.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> tables = symmetric.hellman_tables(key_bits=8, chains=16, chain_length=16, tables=8)
    >>> c = symmetric.spn_encrypt(0, symmetric.spn_key_schedule(0x5C))
    >>> result = symmetric.hellman_attack(tables, c)
    >>> result.key is None or symmetric.spn_encrypt(0, symmetric.spn_key_schedule(result.key)) == c
    True
    """
    check_word(ciphertext, 16, "ciphertext")
    mask = (1 << tables.key_bits) - 1
    p, t = tables.plaintext, tables.chain_length
    encryptions = false_alarms = 0

    def encrypt(key: int) -> int:
        nonlocal encryptions
        encryptions += 1
        return spn_encrypt(p, spn_key_schedule(key))

    for i, table in enumerate(tables.tables):
        ends = dict(table)
        y = (ciphertext ^ i) & mask
        for j in range(t):
            if y in ends:
                x = ends[y]
                for _ in range(t - 1 - j):
                    x = (encrypt(x) ^ i) & mask
                if encrypt(x) == ciphertext:
                    return HellmanResult(x, encryptions, false_alarms)
                false_alarms += 1
            y = (encrypt(y) ^ i) & mask
    return HellmanResult(None, encryptions, false_alarms)
