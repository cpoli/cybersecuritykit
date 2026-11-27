"""Differential cryptanalysis (1990), on Heys's toy SPN.

E. Biham and A. Shamir, "Differential cryptanalysis of DES-like
cryptosystems", *Journal of Cryptology* 4(1), 3-72 (1991; CRYPTO 1990),
https://doi.org/10.1007/BF00630563, taught through H. M. Heys, "A tutorial
on linear and differential cryptanalysis", *Cryptologia* 26(3), 189-221
(2002). Key addition cancels in an XOR difference, so a difference
:math:`\\Delta X` propagates through an S-box to :math:`\\Delta Y` with a
probability read off the difference distribution table
:math:`D[\\Delta X][\\Delta Y] = \\#\\{x : S(x) \\oplus S(x \\oplus \\Delta X) = \\Delta Y\\}`.
Chaining S-box steps gives a characteristic; Heys's runs

.. math::

    \\Delta P = \\texttt{0B00} \\;\\longrightarrow\\; \\Delta U_4 = \\texttt{0606},
    \\qquad p = \\tfrac{8}{16} \\cdot \\left(\\tfrac{6}{16}\\right)^3 = \\tfrac{27}{1024},

through three rounds. For each chosen-plaintext pair, guess the 8 bits of
the last round key over the two active S-boxes, decrypt them one S-box
layer, and count how often the guessed :math:`\\Delta U_4` appears: the
right key scores about :math:`p` per pair, wrong keys far less.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import KeyRecoveryResult
from cybersecuritykit.symmetric.systems.spn import HEYS_SBOX, spn_encrypt
from cybersecuritykit.symmetric.utils.words import check_words

__all__ = ["difference_distribution_table", "differential_attack"]

_INVERSE = tuple(HEYS_SBOX.index(y) for y in range(16))
_INPUT_DIFFERENCE = 0x0B00
_TARGET = (0x6, 0x6)


def check_sbox(sbox: Sequence[int]) -> tuple[int, ...]:
    """Return ``sbox`` as a tuple after checking it is a permutation of 0..15."""
    table = tuple(sbox)
    if sorted(table) != list(range(16)):
        raise ValueError("sbox must be a permutation of 0..15")
    return table


def check_round_keys(round_keys: Sequence[int]) -> tuple[int, ...]:
    """Return the five 16-bit round keys of the 4-round SPN, checked."""
    keys = check_words(round_keys, 16, "round key", 1)
    if len(keys) != 5:
        raise ValueError("need exactly five round keys (a 4-round SPN)")
    return keys


def difference_distribution_table(sbox: Sequence[int]) -> tuple[tuple[int, ...], ...]:
    """The difference distribution table of a 4-bit S-box.

    Parameters
    ----------
    sbox : sequence of int
        A permutation of 0..15.

    Returns
    -------
    tuple of tuple of int
        ``table[dx][dy]`` counts the inputs :math:`x` with
        :math:`S(x) \\oplus S(x \\oplus dx) = dy`.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.difference_distribution_table(symmetric.HEYS_SBOX)[0xB][0x2]
    8
    """
    s = check_sbox(sbox)
    table = [[0] * 16 for _ in range(16)]
    for dx in range(16):
        for x in range(16):
            table[dx][s[x] ^ s[x ^ dx]] += 1
    return tuple(tuple(row) for row in table)


def differential_attack(
    round_keys: Sequence[int], pairs: int = 5000, seed: int = DEFAULT_SEED
) -> KeyRecoveryResult:
    """Recover 8 bits of the last round key with Heys's differential characteristic.

    Parameters
    ----------
    round_keys : sequence of int
        The victim's five 16-bit round keys (4 rounds); only used to encrypt.
    pairs : int, optional
        Chosen-plaintext pairs with difference ``0x0B00``.
    seed : int, optional
        Seed of the plaintexts.

    Returns
    -------
    KeyRecoveryResult
        ``partial_key`` estimates ``round_keys[4] & 0x0F0F``.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> keys = symmetric.spn_round_keys(4, seed=7)
    >>> symmetric.differential_attack(keys).partial_key == keys[4] & 0x0F0F
    True
    """
    keys = check_round_keys(round_keys)
    _validation.integer(pairs, "pairs", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    right_pairs = []
    for _ in range(pairs):
        p = rng.getrandbits(16)
        c1 = spn_encrypt(p, keys)
        c2 = spn_encrypt(p ^ _INPUT_DIFFERENCE, keys)
        # The inactive S-boxes of the last round must show no difference.
        if not (c1 ^ c2) & 0xF0F0:
            right_pairs.append((c1, c2))
    scores = []
    for guess in range(256):
        k2, k4 = guess >> 4, guess & 0xF
        count = 0
        for c1, c2 in right_pairs:
            d2 = _INVERSE[(c1 >> 8 & 0xF) ^ k2] ^ _INVERSE[(c2 >> 8 & 0xF) ^ k2]
            d4 = _INVERSE[(c1 & 0xF) ^ k4] ^ _INVERSE[(c2 & 0xF) ^ k4]
            count += (d2, d4) == _TARGET
        scores.append(float(count))
    best = max(range(256), key=scores.__getitem__)
    return KeyRecoveryResult((best >> 4) << 8 | (best & 0xF), tuple(scores), pairs)
